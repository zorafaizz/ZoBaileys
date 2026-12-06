import { EventEmitter } from 'events'
import P from 'pino'
import { proto } from '../../../WAProto/index.js'
import { DEFAULT_CONNECTION_CONFIG } from '../../Defaults'
import makeWASocket from '../../Socket/index'
import {
	type AnyMessageContent,
	type AuthenticationState,
	type BaileysEventMap,
	DisconnectReason,
	type UserFacingSocketConfig,
	type WABrowserDescription,
	type WACallEvent,
	type WAMessage,
	type WAMessageKey,
	type WAVersion
} from '../../Types'
import { delay, fetchLatestBaileysVersion, makeCacheableSignalKeyStore, useMultiFileAuthState } from '../../Utils'
import { type ILogger } from '../../Utils/logger'
import { createRedactedLogger, LocalMetricsCollector, ZoBaileysError } from '../diagnostics'
import {
	type AIRichResponseInput,
	type AlbumItemInput,
	buildAIRichResponseMessage,
	buildAITableV2Message,
	buildCallLinkCardMessage,
	buildCallLogCardMessage,
	buildCarouselMessage,
	buildContactsArrayMessage,
	buildDocumentWithCaptionMessage,
	type BuilderPolicyOptions,
	buildEventMessage,
	buildFormattedRichTextMessage,
	buildInvoiceMessage,
	buildLiveLocationMessage,
	buildNativeFlowButtonsMessage,
	buildPaymentInviteMessage,
	buildPinInChatMessage,
	buildPollCreationMessage,
	buildRequestPaymentMessage,
	buildScheduledCallMessage,
	buildStickerPackMessage,
	type BuiltMessageEnvelope,
	type CarouselMessageInput,
	type EventMessageInput,
	type FormattedRichTextInput,
	type LiveLocationInput,
	type NativeFlowMessageInput,
	type ParsedInteractiveResponse,
	parseInteractiveResponse,
	type PollCreationInput,
	sendBuiltEnvelope,
	sendMediaAlbum,
	type SendMediaAlbumResult,
	type StickerPackInput
} from '../messaging'
import { createDefaultFeatureRegistry, type FeatureRegistry } from '../registry'
import {
	AtomicFileAuthAdapter,
	type AuthStorageAdapter,
	type BackoffConfig,
	createAes256GcmStorageHook,
	EventDeduplicator,
	type FailureKind,
	type LifecycleSnapshot,
	type LifecycleState,
	LifecycleStateMachine,
	MemoryAuthAdapter,
	toBaileysAuthState
} from '../session'

export type WASocket = ReturnType<typeof makeWASocket>

export type ZoBaileysLogLevel = 'silent' | 'fatal' | 'error' | 'warn' | 'info' | 'debug' | 'trace'

export type ZoBaileysAuthConfig =
	| {
			/** Transactional atomic file store (default, recommended for production bots). */
			type: 'atomic-file'
			/** Directory where auth credentials and Signal keys are persisted. Defaults to `./zobaileys_auth`. */
			dir?: string
			/** Optional 32-byte key to encrypt auth files at rest using AES-256-GCM. */
			encryptionKey?: Uint8Array
	  }
	| {
			/** Standard Baileys multi-file JSON directory store. */
			type: 'multi-file'
			/** Directory path. Defaults to `./baileys_auth_info`. */
			dir?: string
	  }
	| {
			/** Ephemeral in-memory store for tests or short-lived previews. */
			type: 'memory'
	  }
	| {
			/** Bring-your-own AuthStorageAdapter (SQLite, Redis, Postgres, etc.). */
			type: 'custom'
			adapter: AuthStorageAdapter
	  }

export type ZoBaileysPairingConfig =
	| {
			/** Scan QR code in WhatsApp Linked Devices (default). */
			mode: 'qr'
	  }
	| {
			/** Link via 8-character pairing code without scanning a QR code. */
			mode: 'code'
			/** Phone number in international format, e.g. `15551234567`. */
			phoneNumber: string
			/** Optional custom 8-character alphanumeric pairing code. */
			customCode?: string
	  }

export type ZoBaileysReconnectConfig =
	| boolean
	| ({
			enabled?: boolean
	  } & Partial<BackoffConfig>)

export interface ZoBaileysLoggingConfig {
	/** Pino log level. Defaults to `'warn'` so terminal output stays clean. */
	level?: ZoBaileysLogLevel
	/** Redact keys, tokens, JIDs, and raw message text from logs. Defaults to `true`. */
	redact?: boolean
	/** Custom logger instance overriding the built-in Pino logger. */
	logger?: ILogger
}

export interface ZoBaileysConfig {
	/** Logical identifier used in logs, metrics, and deduplication scopes. Defaults to `'default'`. */
	sessionId?: string
	/** Session credential storage backend. Defaults to `{ type: 'atomic-file', dir: './zobaileys_auth' }`. */
	auth?: ZoBaileysAuthConfig
	/** Authentication onboarding mode (`qr` or `code`). Defaults to `{ mode: 'qr' }`. */
	pairing?: ZoBaileysPairingConfig
	/** Automatic bounded jittered reconnect policy. Defaults to `true`. */
	reconnect?: ZoBaileysReconnectConfig
	/** Structured logging & secret redaction configuration. Defaults to `{ level: 'warn', redact: true }`. */
	logging?: ZoBaileysLoggingConfig
	/**
	 * Controls opt-in experimental builders (buttons, carousels, polls, AI cards, etc.).
	 * - `true` (default): enables all experimental builders out of the box.
	 * - `false`: requires explicit `registry.enableExperimental(id)`.
	 * - `string[]`: enables only the specified feature IDs.
	 */
	experimental?: boolean | readonly string[]
	/** Fallback behavior if a disabled feature builder is invoked. Defaults to `'text'`. */
	fallback?: 'throw' | 'text'
	/** Browser tuple displayed in WhatsApp Linked Devices. Defaults to `['ZoBaileys', 'Chrome', '1.0.0']`. */
	browser?: WABrowserDescription
	/** Fetch latest WhatsApp Web protocol version automatically. Defaults to `true`. */
	fetchLatestVersion?: boolean
	/** Deduplicate replayed `messages.upsert` events within a bounded TTL cache. Defaults to `true`. */
	dedup?: boolean | { ttlMs?: number; maxEntries?: number }
	/** Automatically call `connect()` inside `createZoBaileys()`. Defaults to `false`. */
	autoConnect?: boolean
	/** Advanced low-level `makeWASocket` overrides merged before connection. */
	socketOptions?: Partial<UserFacingSocketConfig>
	/** Custom socket factory for testing or instrumentation. Defaults to `makeWASocket`. */
	socketFactory?: (config: UserFacingSocketConfig) => WASocket
}

export interface ZoBaileysMessageContext {
	id: string
	jid: string
	sender: string
	fromMe: boolean
	isGroup: boolean
	pushName?: string
	timestamp: number
	text: string
	interactive: ParsedInteractiveResponse | null
	raw: WAMessage
	reply(text: string): Promise<WAMessage | undefined>
	react(emoji: string): Promise<WAMessage | undefined>
	typing(durationMs?: number): Promise<void>
}

export interface ZoBaileysDisconnectInfo {
	statusCode?: number
	shouldReconnect: boolean
	attempt: number
	error?: unknown
}

export interface ZoBaileysEventMap {
	qr: [qr: string]
	'pairing-code': [code: string]
	ready: [user: { id: string; name?: string }]
	disconnected: [info: ZoBaileysDisconnectInfo]
	message: [ctx: ZoBaileysMessageContext]
	interactive: [response: ParsedInteractiveResponse, ctx: ZoBaileysMessageContext]
	call: [calls: WACallEvent[]]
	lifecycle: [snapshot: LifecycleSnapshot]
	error: [error: Error]
}

interface ResolvedAuthHandle {
	state: AuthenticationState
	saveCreds: () => Promise<void>
}

/**
 * Unwrap nested ephemeral/view-once containers and extract human-readable text or caption.
 */
export function extractMessageText(message?: proto.IMessage | null): string {
	let current = message ?? undefined
	let guard = 0
	while (current && guard < 4) {
		guard += 1
		if (current.ephemeralMessage?.message) {
			current = current.ephemeralMessage.message
			continue
		}

		if (current.viewOnceMessage?.message) {
			current = current.viewOnceMessage.message
			continue
		}

		if (current.viewOnceMessageV2?.message) {
			current = current.viewOnceMessageV2.message
			continue
		}

		if (current.viewOnceMessageV2Extension?.message) {
			current = current.viewOnceMessageV2Extension.message
			continue
		}

		if (current.documentWithCaptionMessage?.message) {
			current = current.documentWithCaptionMessage.message
			continue
		}

		break
	}

	if (!current) {
		return ''
	}

	const interactive = parseInteractiveResponse(current)
	if (interactive?.displayText) {
		return interactive.displayText
	}

	return (
		current.conversation ||
		current.extendedTextMessage?.text ||
		current.imageMessage?.caption ||
		current.videoMessage?.caption ||
		current.documentMessage?.caption ||
		interactive?.selectedId ||
		''
	)
}

function getBoomStatusCode(err: unknown): number | undefined {
	if (!err || typeof err !== 'object') {
		return undefined
	}

	const maybeOutput = (err as { output?: { statusCode?: unknown } }).output
	if (typeof maybeOutput?.statusCode === 'number') {
		return maybeOutput.statusCode
	}

	const maybeDataStatus = (err as { data?: { statusCode?: unknown } }).data
	if (typeof maybeDataStatus?.statusCode === 'number') {
		return maybeDataStatus.statusCode
	}

	return undefined
}

function classifyDisconnectFailure(statusCode: number | undefined, intentional: boolean): FailureKind {
	if (intentional) {
		return 'intentional-shutdown'
	}

	if (
		statusCode === DisconnectReason.loggedOut ||
		statusCode === DisconnectReason.forbidden ||
		statusCode === DisconnectReason.connectionReplaced ||
		statusCode === DisconnectReason.badSession
	) {
		return 'fatal-auth'
	}

	return 'retryable-network'
}

/**
 * High-level ergonomic WhatsApp Web client wrapping ZoBaileys `makeWASocket`,
 * transactional auth storage, lifecycle auto-reconnect, redacted logging, and rich builders.
 */
export class ZoBaileysClient {
	public readonly sessionId: string
	public readonly registry: FeatureRegistry
	public readonly metrics: LocalMetricsCollector
	public readonly lifecycle: LifecycleStateMachine
	public readonly logger: ILogger

	private readonly config: ZoBaileysConfig
	private readonly emitter = new EventEmitter()
	private readonly deduplicator: EventDeduplicator | null
	private readonly fallbackMode: 'none' | 'text'
	private readonly reconnectEnabled: boolean
	private sock: WASocket | null = null
	private authHandle: ResolvedAuthHandle | null = null
	private pairingRequested = false
	private intentionalDisconnect = false

	constructor(config: ZoBaileysConfig = {}) {
		this.config = config
		this.sessionId = config.sessionId ?? 'default'
		this.fallbackMode = config.fallback === 'throw' ? 'none' : 'text'

		const loggingCfg = config.logging ?? {}
		const baseLogger =
			loggingCfg.logger ??
			P({
				level: loggingCfg.level ?? 'warn',
				timestamp: () => `,"time":"${new Date().toJSON()}"`
			})
		this.logger = loggingCfg.redact === false ? baseLogger : createRedactedLogger(baseLogger, this.sessionId)

		this.metrics = new LocalMetricsCollector(this.sessionId)
		this.registry = createDefaultFeatureRegistry()
		this.configureExperimentalFeatures(config.experimental)

		const reconnectCfg = config.reconnect
		if (reconnectCfg === false) {
			this.reconnectEnabled = false
			this.lifecycle = new LifecycleStateMachine(this.sessionId, { maxAttempts: 0 })
		} else if (typeof reconnectCfg === 'object') {
			this.reconnectEnabled = reconnectCfg.enabled !== false
			const { enabled: _ignored, ...backoff } = reconnectCfg
			void _ignored
			this.lifecycle = new LifecycleStateMachine(
				this.sessionId,
				this.reconnectEnabled ? backoff : { ...backoff, maxAttempts: 0 }
			)
		} else {
			this.reconnectEnabled = true
			this.lifecycle = new LifecycleStateMachine(this.sessionId)
		}

		this.lifecycle.onChange(snap => {
			this.emitter.emit('lifecycle', snap)
		})

		if (config.dedup === false) {
			this.deduplicator = null
		} else {
			const dedupOpts = typeof config.dedup === 'object' ? config.dedup : undefined
			this.deduplicator = new EventDeduplicator(this.sessionId, dedupOpts)
		}
	}

	private configureExperimentalFeatures(experimental: ZoBaileysConfig['experimental']): void {
		if (experimental === false) {
			return
		}

		if (Array.isArray(experimental)) {
			for (const id of experimental) {
				this.registry.enableExperimental(id)
			}

			return
		}

		for (const desc of this.registry.list()) {
			if (desc.stability === 'experimental' || desc.requiresOptIn) {
				this.registry.enableExperimental(desc.id)
			}
		}
	}

	on<K extends keyof ZoBaileysEventMap>(event: K, listener: (...args: ZoBaileysEventMap[K]) => void): this {
		this.emitter.on(event, listener as (...args: unknown[]) => void)
		return this
	}

	once<K extends keyof ZoBaileysEventMap>(event: K, listener: (...args: ZoBaileysEventMap[K]) => void): this {
		this.emitter.once(event, listener as (...args: unknown[]) => void)
		return this
	}

	off<K extends keyof ZoBaileysEventMap>(event: K, listener: (...args: ZoBaileysEventMap[K]) => void): this {
		this.emitter.off(event, listener as (...args: unknown[]) => void)
		return this
	}

	getState(): LifecycleState {
		return this.lifecycle.getState()
	}

	isConnected(): boolean {
		return this.lifecycle.getState() === 'open' && this.sock !== null
	}

	get raw(): WASocket {
		if (!this.sock) {
			throw new ZoBaileysError('ZoBaileys socket is not connected; call connect() first', {
				reasonCode: 'ERR_LIFECYCLE_STATE',
				statusCode: 503
			})
		}

		return this.sock
	}

	private async resolveAuth(): Promise<ResolvedAuthHandle> {
		if (this.authHandle) {
			return this.authHandle
		}

		const authCfg = this.config.auth ?? { type: 'atomic-file', dir: './zobaileys_auth' }
		if (authCfg.type === 'multi-file') {
			this.authHandle = await useMultiFileAuthState(authCfg.dir ?? './baileys_auth_info')
			return this.authHandle
		}

		if (authCfg.type === 'memory') {
			this.authHandle = await toBaileysAuthState(new MemoryAuthAdapter())
			return this.authHandle
		}

		if (authCfg.type === 'custom') {
			this.authHandle = await toBaileysAuthState(authCfg.adapter)
			return this.authHandle
		}

		const cryptoHook = authCfg.encryptionKey ? createAes256GcmStorageHook(authCfg.encryptionKey) : undefined
		const adapter = new AtomicFileAuthAdapter(authCfg.dir ?? './zobaileys_auth', { cryptoHook })
		this.authHandle = await toBaileysAuthState(adapter)
		return this.authHandle
	}

	private async resolveProtocolVersion(): Promise<WAVersion> {
		if (this.config.socketOptions?.version) {
			return this.config.socketOptions.version
		}

		if (this.config.fetchLatestVersion !== false) {
			try {
				const { version } = await fetchLatestBaileysVersion()
				return version
			} catch (err) {
				this.logger.warn({ err }, 'failed to fetch latest WA version, falling back to bundled default')
			}
		}

		return DEFAULT_CONNECTION_CONFIG.version
	}

	/**
	 * Initialize auth state, open the WhatsApp Web socket, and wire automatic lifecycle & message handlers.
	 */
	async connect(): Promise<WASocket> {
		this.intentionalDisconnect = false
		this.pairingRequested = false

		if (this.lifecycle.getState() === 'open' && this.sock) {
			return this.sock
		}

		const auth = await this.resolveAuth()
		const version = await this.resolveProtocolVersion()

		if (this.lifecycle.getState() === 'initial' || this.lifecycle.getState() === 'closed') {
			this.lifecycle.beginConnect()
		}

		const factory = this.config.socketFactory ?? makeWASocket
		const sock = factory({
			version,
			browser: this.config.browser ?? ['ZoBaileys', 'Chrome', '1.0.0'],
			logger: this.logger,
			printQRInTerminal: false,
			...this.config.socketOptions,
			auth: this.config.socketOptions?.auth ?? {
				creds: auth.state.creds,
				keys: makeCacheableSignalKeyStore(auth.state.keys, this.logger)
			}
		})

		this.sock = sock
		this.bindSocketEvents(sock, auth)
		return sock
	}

	private bindSocketEvents(sock: WASocket, auth: ResolvedAuthHandle): void {
		sock.ev.on('creds.update', () => {
			void auth.saveCreds().catch(err => {
				const error = err instanceof Error ? err : new Error(String(err))
				this.metrics.incrementError('ERR_STORAGE_TX')
				this.emitter.emit('error', error)
			})
		})

		sock.ev.on('connection.update', update => {
			void this.handleConnectionUpdate(sock, auth, update)
		})

		sock.ev.on('messages.upsert', upsert => {
			this.handleMessagesUpsert(upsert)
		})

		sock.ev.on('call', calls => {
			this.emitter.emit('call', calls)
		})
	}

	private async handleConnectionUpdate(
		sock: WASocket,
		auth: ResolvedAuthHandle,
		update: BaileysEventMap['connection.update']
	): Promise<void> {
		const { connection, lastDisconnect, qr } = update

		if (qr) {
			if (this.lifecycle.getState() === 'connecting') {
				this.lifecycle.markAuthenticating()
			}

			const pairingCfg = this.config.pairing
			if (pairingCfg?.mode === 'code' && !auth.state.creds.registered && !this.pairingRequested) {
				this.pairingRequested = true
				const cleanPhone = pairingCfg.phoneNumber.replace(/\D/g, '')
				if (!cleanPhone) {
					this.emitter.emit(
						'error',
						new ZoBaileysError('Pairing code mode requires a valid phone number', {
							reasonCode: 'ERR_VALIDATION',
							statusCode: 400
						})
					)
				} else {
					try {
						const code = await sock.requestPairingCode(cleanPhone, pairingCfg.customCode)
						this.emitter.emit('pairing-code', code)
					} catch (err) {
						this.pairingRequested = false
						const error = err instanceof Error ? err : new Error(String(err))
						this.metrics.incrementError('ERR_PROTOCOL_INVALID')
						this.emitter.emit('error', error)
					}
				}
			} else {
				this.emitter.emit('qr', qr)
			}
		}

		if (connection === 'open') {
			this.pairingRequested = false
			if (this.lifecycle.getState() !== 'open') {
				this.lifecycle.markOpen()
			}

			this.emitter.emit('ready', {
				id: sock.user?.id ?? auth.state.creds.me?.id ?? 'unknown',
				name: sock.user?.name ?? auth.state.creds.me?.name
			})
			return
		}

		if (connection === 'close') {
			const statusCode = getBoomStatusCode(lastDisconnect?.error)
			const kind = classifyDisconnectFailure(statusCode, this.intentionalDisconnect)
			const willAttemptReconnect = !this.intentionalDisconnect && this.reconnectEnabled && kind === 'retryable-network'

			if (willAttemptReconnect) {
				this.metrics.incrementReconnects()
				try {
					const scheduled = await this.lifecycle.scheduleReconnect(kind, async () => {
						this.sock = null
						await this.reconnectSocketOnly()
					})
					this.emitter.emit('disconnected', {
						statusCode,
						shouldReconnect: scheduled,
						attempt: this.lifecycle.getAttempt(),
						error: lastDisconnect?.error
					})
				} catch (err) {
					const error = err instanceof Error ? err : new Error(String(err))
					this.metrics.incrementError(error instanceof ZoBaileysError ? error.reasonCode : 'ERR_RECONNECT_EXHAUSTED')
					this.emitter.emit('disconnected', {
						statusCode,
						shouldReconnect: false,
						attempt: this.lifecycle.getAttempt(),
						error
					})
					this.emitter.emit('error', error)
				}
			} else {
				try {
					await this.lifecycle.scheduleReconnect(kind, async () => {})
				} catch {
					// Already terminal
				}

				this.emitter.emit('disconnected', {
					statusCode,
					shouldReconnect: false,
					attempt: this.lifecycle.getAttempt(),
					error: lastDisconnect?.error
				})
			}
		}
	}

	private async reconnectSocketOnly(): Promise<void> {
		const auth = await this.resolveAuth()
		const version = await this.resolveProtocolVersion()
		const factory = this.config.socketFactory ?? makeWASocket
		const sock = factory({
			version,
			browser: this.config.browser ?? ['ZoBaileys', 'Chrome', '1.0.0'],
			logger: this.logger,
			printQRInTerminal: false,
			...this.config.socketOptions,
			auth: this.config.socketOptions?.auth ?? {
				creds: auth.state.creds,
				keys: makeCacheableSignalKeyStore(auth.state.keys, this.logger)
			}
		})
		this.sock = sock
		this.bindSocketEvents(sock, auth)
	}

	private handleMessagesUpsert(upsert: BaileysEventMap['messages.upsert']): void {
		for (const msg of upsert.messages) {
			const jid = msg.key.remoteJid ?? ''
			const id = msg.key.id ?? ''
			if (!jid) {
				continue
			}

			if (this.deduplicator && id && this.deduplicator.seenOrRecord('messages.upsert', `${jid}:${id}`)) {
				this.metrics.incrementDeduplicated()
				continue
			}

			const interactive = parseInteractiveResponse(msg.message)
			const text = extractMessageText(msg.message)
			const sender = msg.key.participant || jid
			const tsValue = Number(msg.messageTimestamp ?? 0)

			const ctx: ZoBaileysMessageContext = {
				id,
				jid,
				sender,
				fromMe: Boolean(msg.key.fromMe),
				isGroup: jid.endsWith('@g.us'),
				pushName: msg.pushName ?? undefined,
				timestamp: Number.isFinite(tsValue) && tsValue > 0 ? tsValue : Math.floor(Date.now() / 1000),
				text,
				interactive,
				raw: msg,
				reply: (replyText: string) => this.reply(jid, replyText, msg),
				react: (emoji: string) => this.react(jid, msg.key, emoji),
				typing: (durationMs?: number) => this.typing(jid, durationMs)
			}

			this.emitter.emit('message', ctx)
			if (interactive) {
				this.emitter.emit('interactive', interactive, ctx)
			}
		}
	}

	/**
	 * Gracefully close the active WebSocket connection and stop any pending reconnect timers.
	 */
	async disconnect(): Promise<void> {
		this.intentionalDisconnect = true
		const currentSock = this.sock
		this.sock = null
		if (currentSock) {
			try {
				await currentSock.end(undefined)
			} catch {
				// Ignore errors during intentional close
			}
		}

		await this.lifecycle.shutdown()
	}

	private buildPolicy(overrides?: BuilderPolicyOptions): BuilderPolicyOptions {
		const fallback = overrides?.fallback ?? this.fallbackMode
		return {
			registry: overrides?.registry ?? this.registry,
			fallback
		}
	}

	async sendText(
		jid: string,
		text: string,
		options?: Parameters<WASocket['sendMessage']>[2]
	): Promise<WAMessage | undefined> {
		return this.raw.sendMessage(jid, { text }, options)
	}

	async reply(jid: string, text: string, quoted: WAMessage): Promise<WAMessage | undefined> {
		return this.raw.sendMessage(jid, { text }, { quoted })
	}

	async react(jid: string, key: WAMessageKey, emoji: string): Promise<WAMessage | undefined> {
		return this.raw.sendMessage(jid, { react: { text: emoji, key } })
	}

	async typing(jid: string, durationMs = 2000): Promise<void> {
		await this.raw.sendPresenceUpdate('available', jid)
		await this.raw.sendPresenceUpdate('composing', jid)
		if (durationMs > 0) {
			await delay(durationMs)
		}

		await this.raw.sendPresenceUpdate('paused', jid)
	}

	async recording(jid: string, durationMs = 2000): Promise<void> {
		await this.raw.sendPresenceUpdate('available', jid)
		await this.raw.sendPresenceUpdate('recording', jid)
		if (durationMs > 0) {
			await delay(durationMs)
		}

		await this.raw.sendPresenceUpdate('paused', jid)
	}

	async sendEnvelope(
		jid: string,
		envelope: BuiltMessageEnvelope,
		options?: { userJid?: string }
	): Promise<{ messageId: string | undefined; usedFallback: boolean; additionalNodesCount: number }> {
		if (envelope.usedFallback) {
			this.metrics.incrementFallbacks()
		}

		const sock = this.raw

		return sendBuiltEnvelope(
			{
				user: sock.user,
				sendMessage: (targetJid, content) => sock.sendMessage(targetJid, content as unknown as AnyMessageContent),
				relayMessage: sock.relayMessage
			},
			jid,
			envelope,
			options
		)
	}

	async sendButtons(jid: string, input: NativeFlowMessageInput, policy?: BuilderPolicyOptions) {
		const envelope = buildNativeFlowButtonsMessage(input, this.buildPolicy(policy))
		return this.sendEnvelope(jid, envelope)
	}

	async sendCarousel(jid: string, input: CarouselMessageInput, policy?: BuilderPolicyOptions) {
		const envelope = buildCarouselMessage(input, this.buildPolicy(policy))
		return this.sendEnvelope(jid, envelope)
	}

	async sendAlbum(jid: string, items: readonly AlbumItemInput[]): Promise<SendMediaAlbumResult> {
		const sock = this.raw

		return sendMediaAlbum(
			{
				sendMessage: (targetJid, content) => sock.sendMessage(targetJid, content as unknown as AnyMessageContent)
			},
			jid,
			items
		)
	}

	async sendPoll(
		jid: string,
		input: Omit<PollCreationInput, 'options'> & { options?: readonly string[]; values?: readonly string[] },
		policy?: BuilderPolicyOptions
	) {
		const normalizedOptions = input.options ?? input.values ?? []
		const envelope = buildPollCreationMessage(
			{
				name: input.name,
				options: normalizedOptions,
				selectableOptionsCount: input.selectableOptionsCount,
				encKey: input.encKey
			},
			this.buildPolicy(policy)
		)

		return this.sendEnvelope(jid, envelope)
	}

	async sendEvent(jid: string, input: EventMessageInput, policy?: BuilderPolicyOptions) {
		const envelope = buildEventMessage(input, this.buildPolicy(policy))
		return this.sendEnvelope(jid, envelope)
	}

	async sendAIRich(jid: string, input: AIRichResponseInput, policy?: BuilderPolicyOptions) {
		const envelope = buildAIRichResponseMessage(input, this.buildPolicy(policy))
		return this.sendEnvelope(jid, envelope)
	}

	async sendAITable(
		jid: string,
		input: {
			title: string
			headers: readonly string[]
			rows: ReadonlyArray<readonly string[]>
			isGroup?: boolean
			renderMode?: 'interactive_card' | 'proto_bot_forwarded'
		}
	) {
		const envelope = buildAITableV2Message(input)
		return this.sendEnvelope(jid, envelope)
	}

	async sendLocation(
		jid: string,
		location: { latitude: number; longitude: number; name?: string; address?: string }
	): Promise<WAMessage | undefined> {
		return this.raw.sendMessage(jid, {
			location: {
				degreesLatitude: location.latitude,
				degreesLongitude: location.longitude,
				name: location.name,
				address: location.address
			}
		})
	}

	async sendLiveLocation(jid: string, input: LiveLocationInput) {
		const envelope = buildLiveLocationMessage(input)
		return this.sendEnvelope(jid, envelope)
	}

	async sendContacts(
		jid: string,
		input: { displayName: string; contacts: ReadonlyArray<{ displayName: string; vcard: string }> }
	) {
		const envelope = buildContactsArrayMessage(input)
		return this.sendEnvelope(jid, envelope)
	}

	async sendStickerPack(jid: string, input: StickerPackInput, policy?: BuilderPolicyOptions) {
		const envelope = buildStickerPackMessage(input, this.buildPolicy(policy))
		return this.sendEnvelope(jid, envelope)
	}

	async sendDocumentWithCaption(
		jid: string,
		input: { documentMessage: proto.Message.IDocumentMessage; caption?: string }
	) {
		const envelope = buildDocumentWithCaptionMessage(input)
		return this.sendEnvelope(jid, envelope)
	}

	async sendInvoice(jid: string, input: { note: string; token?: string }) {
		const envelope = buildInvoiceMessage(input)
		return this.sendEnvelope(jid, envelope)
	}

	async sendPaymentInvite(jid: string, input: { serviceType?: 'FBPAY' | 'NOVI' | 'UPI'; expiryTimestampSec?: number }) {
		const envelope = buildPaymentInviteMessage(input)
		return this.sendEnvelope(jid, envelope)
	}

	async sendRequestPayment(
		jid: string,
		input: {
			currencyCode?: string
			amount1000: number
			requestFrom: string
			noteText: string
			expiryTimestampSec?: number
		}
	) {
		const envelope = buildRequestPaymentMessage(input)
		return this.sendEnvelope(jid, envelope)
	}

	async sendCallLinkCard(jid: string, input: { callType: 'audio' | 'video'; token: string; caption?: string }) {
		const envelope = buildCallLinkCardMessage(input)
		return this.sendEnvelope(jid, envelope)
	}

	async sendScheduledCall(
		jid: string,
		input: { title: string; scheduledTimestampMs: number; callType?: 'VOICE' | 'VIDEO' }
	) {
		const envelope = buildScheduledCallMessage(input)
		return this.sendEnvelope(jid, envelope)
	}

	async sendCallLogCard(
		jid: string,
		input: {
			isVideo?: boolean
			durationSecs?: number
			callOutcome?: 'CONNECTED' | 'MISSED' | 'REJECTED'
			callType?: 'REGULAR' | 'SCHEDULED_CALL' | 'VOICE_CHAT'
		}
	) {
		const envelope = buildCallLogCardMessage(input)
		return this.sendEnvelope(jid, envelope)
	}

	async sendFormattedText(jid: string, input: FormattedRichTextInput) {
		const envelope = buildFormattedRichTextMessage(input)
		return this.sendEnvelope(jid, envelope)
	}

	async pinMessage(jid: string, messageKey: proto.IMessageKey, durationSeconds: 86400 | 604800 | 2592000 = 86400) {
		const envelope = buildPinInChatMessage({ messageKey, pin: true, durationSeconds }, this.buildPolicy())
		return this.sendEnvelope(jid, envelope)
	}

	async unpinMessage(jid: string, messageKey: proto.IMessageKey) {
		const envelope = buildPinInChatMessage({ messageKey, pin: false }, this.buildPolicy())
		return this.sendEnvelope(jid, envelope)
	}
}

/**
 * Create a pre-configured `ZoBaileysClient` instance.
 * By default, attaches listeners before calling `wa.connect()`, or set `autoConnect: true`.
 */
export async function createZoBaileys(config: ZoBaileysConfig = {}): Promise<ZoBaileysClient> {
	const client = new ZoBaileysClient(config)
	if (config.autoConnect) {
		await client.connect()
	}

	return client
}
