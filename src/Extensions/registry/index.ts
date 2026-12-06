import { ZoBaileysError } from '../diagnostics'

export type FeatureStability = 'stable-offline' | 'experimental' | 'disabled'

export type FeatureProtocolState =
	'SCHEMA_ONLY' | 'BUILDER_IMPLEMENTED' | 'OFFLINE_VERIFIED' | 'LIVE_PENDING' | 'LIVE_VERIFIED' | 'LIVE_UNSUPPORTED'

export type FeatureRiskLevel = 'low' | 'medium' | 'high'

export interface FeatureDescriptor {
	id: string
	name: string
	stability: FeatureStability
	protocolState: FeatureProtocolState
	risk: FeatureRiskLevel
	requiresOptIn: boolean
	optionalDependencies: readonly string[]
	prerequisites: readonly string[]
	supportsTextFallback: boolean
	notes?: string
}

export interface FeatureRegistryOptions {
	enabledExperimentalFeatures?: readonly string[]
	disabledFeatures?: readonly string[]
}

/**
 * Instance-scoped registry describing extension availability, stability, and opt-in policy.
 * Never makes network calls or guesses server support during initialization.
 */
export class FeatureRegistry {
	private readonly features = new Map<string, FeatureDescriptor>()
	private readonly optedIn = new Set<string>()
	private readonly disabledOverrides = new Set<string>()

	constructor(descriptors: readonly FeatureDescriptor[] = [], options: FeatureRegistryOptions = {}) {
		for (const d of descriptors) {
			this.features.set(d.id, { ...d })
		}

		for (const id of options.enabledExperimentalFeatures ?? []) {
			this.optedIn.add(id)
		}

		for (const id of options.disabledFeatures ?? []) {
			this.disabledOverrides.add(id)
		}
	}

	register(descriptor: FeatureDescriptor): void {
		this.features.set(descriptor.id, { ...descriptor })
	}

	get(featureId: string): FeatureDescriptor | undefined {
		return this.features.get(featureId)
	}

	list(): FeatureDescriptor[] {
		return [...this.features.values()]
	}

	enableExperimental(featureId: string): void {
		const desc = this.features.get(featureId)
		if (!desc) {
			throw new ZoBaileysError(`Unknown feature id: ${featureId}`, {
				reasonCode: 'ERR_FEATURE_DISABLED',
				statusCode: 404,
				featureId
			})
		}

		if (desc.stability === 'disabled' || this.disabledOverrides.has(featureId)) {
			throw new ZoBaileysError(`Feature ${featureId} is disabled by policy`, {
				reasonCode: 'ERR_FEATURE_DISABLED',
				statusCode: 403,
				featureId
			})
		}

		this.optedIn.add(featureId)
	}

	disableFeature(featureId: string): void {
		this.optedIn.delete(featureId)
		this.disabledOverrides.add(featureId)
	}

	isEnabled(featureId: string): boolean {
		if (this.disabledOverrides.has(featureId)) {
			return false
		}

		const desc = this.features.get(featureId)
		if (!desc || desc.stability === 'disabled') {
			return false
		}

		if (desc.requiresOptIn || desc.stability === 'experimental') {
			return this.optedIn.has(featureId)
		}

		return true
	}

	assertEnabled(featureId: string): FeatureDescriptor {
		const desc = this.features.get(featureId)
		if (!desc || desc.stability === 'disabled' || this.disabledOverrides.has(featureId)) {
			throw new ZoBaileysError(`Feature ${featureId} is disabled or unregistered`, {
				reasonCode: 'ERR_FEATURE_DISABLED',
				statusCode: 403,
				featureId
			})
		}

		if ((desc.requiresOptIn || desc.stability === 'experimental') && !this.optedIn.has(featureId)) {
			throw new ZoBaileysError(`Feature ${featureId} requires explicit experimental opt-in`, {
				reasonCode: 'ERR_EXPERIMENTAL_OPT_IN_REQUIRED',
				statusCode: 403,
				featureId
			})
		}

		return desc
	}
}

export const DEFAULT_FEATURE_DESCRIPTORS: readonly FeatureDescriptor[] = [
	{
		id: 'TRN-LIFECYCLE-FSM',
		name: 'Connection Lifecycle State Machine',
		stability: 'stable-offline',
		protocolState: 'OFFLINE_VERIFIED',
		risk: 'low',
		requiresOptIn: false,
		optionalDependencies: [],
		prerequisites: [],
		supportsTextFallback: false
	},
	{
		id: 'AUTH-STORAGE-CONTRACT',
		name: 'Transactional Auth Storage Adapter',
		stability: 'stable-offline',
		protocolState: 'OFFLINE_VERIFIED',
		risk: 'low',
		requiresOptIn: false,
		optionalDependencies: [],
		prerequisites: [],
		supportsTextFallback: false
	},
	{
		id: 'ID-PN-LID-ISOLATION',
		name: 'Session-Isolated Identity Resolver',
		stability: 'stable-offline',
		protocolState: 'OFFLINE_VERIFIED',
		risk: 'low',
		requiresOptIn: false,
		optionalDependencies: [],
		prerequisites: [],
		supportsTextFallback: false
	},
	{
		id: 'MED-SSRF-BOUNDED-FETCH',
		name: 'SSRF-Safe Bounded Media Fetcher',
		stability: 'stable-offline',
		protocolState: 'OFFLINE_VERIFIED',
		risk: 'low',
		requiresOptIn: false,
		optionalDependencies: ['sharp', 'jimp', 'audio-decode', 'link-preview-js'],
		prerequisites: [],
		supportsTextFallback: false
	},
	{
		id: 'MSG-CORE-SEND-RECV',
		name: 'Core Messaging, Pins & Events',
		stability: 'stable-offline',
		protocolState: 'OFFLINE_VERIFIED',
		risk: 'low',
		requiresOptIn: false,
		optionalDependencies: [],
		prerequisites: [],
		supportsTextFallback: true
	},
	{
		id: 'RICH-NATIVE-FLOW-BUTTONS',
		name: 'Native Flow Interactive Buttons & Lists',
		stability: 'experimental',
		protocolState: 'LIVE_PENDING',
		risk: 'medium',
		requiresOptIn: true,
		optionalDependencies: [],
		prerequisites: ['WAProto.Message.InteractiveMessage'],
		supportsTextFallback: true,
		notes: 'Offline schema verified; live WhatsApp client rendering requires Phase 1 test verification.'
	},
	{
		id: 'RICH-CAROUSEL',
		name: 'Interactive Carousel Builder',
		stability: 'experimental',
		protocolState: 'LIVE_PENDING',
		risk: 'medium',
		requiresOptIn: true,
		optionalDependencies: [],
		prerequisites: ['WAProto.Message.InteractiveMessage.CarouselMessage'],
		supportsTextFallback: true
	},
	{
		id: 'RICH-ALBUM-CONTAINER',
		name: 'Album Container Builder',
		stability: 'experimental',
		protocolState: 'LIVE_PENDING',
		risk: 'medium',
		requiresOptIn: true,
		optionalDependencies: [],
		prerequisites: ['WAProto.Message.AlbumMessage'],
		supportsTextFallback: true
	},
	{
		id: 'RICH-AI-RICH-RESPONSE',
		name: 'AI Rich Response Builder',
		stability: 'experimental',
		protocolState: 'LIVE_PENDING',
		risk: 'medium',
		requiresOptIn: true,
		optionalDependencies: [],
		prerequisites: ['WAProto.AIRichResponseMessage'],
		supportsTextFallback: true,
		notes: 'Does not inject spoofed bot verification metadata.'
	},
	{
		id: 'MSG-KEEP-IN-CHAT',
		name: 'Keep-In-Chat Relay Builder',
		stability: 'experimental',
		protocolState: 'LIVE_PENDING',
		risk: 'low',
		requiresOptIn: true,
		optionalDependencies: [],
		prerequisites: ['WAProto.Message.KeepInChatMessage'],
		supportsTextFallback: false
	},
	{
		id: 'MSG-POLL-VOTE-HELPER',
		name: 'Poll Creation & Vote Helper',
		stability: 'experimental',
		protocolState: 'LIVE_PENDING',
		risk: 'medium',
		requiresOptIn: true,
		optionalDependencies: [],
		prerequisites: ['WAProto.Message.PollCreationMessage'],
		supportsTextFallback: true
	},
	{
		id: 'MED-STICKER-PACK',
		name: 'Sticker Pack Builder',
		stability: 'experimental',
		protocolState: 'LIVE_PENDING',
		risk: 'low',
		requiresOptIn: true,
		optionalDependencies: [],
		prerequisites: ['WAProto.Message.StickerPackMessage'],
		supportsTextFallback: false
	},
	{
		id: 'BIZ-PAYMENT-ORDER-DISPLAY',
		name: 'Order & Payment Display Message Builder',
		stability: 'experimental',
		protocolState: 'LIVE_PENDING',
		risk: 'medium',
		requiresOptIn: true,
		optionalDependencies: [],
		prerequisites: ['WAProto.Message.OrderMessage'],
		supportsTextFallback: true,
		notes: 'Display schema builder only; does not execute payments.'
	},
	{
		id: 'CH-NEWSLETTER-EXPLICIT',
		name: 'Explicit Caller-Initiated Channel Helpers',
		stability: 'experimental',
		protocolState: 'LIVE_PENDING',
		risk: 'low',
		requiresOptIn: true,
		optionalDependencies: [],
		prerequisites: [],
		supportsTextFallback: false
	},
	{
		id: 'CH-STATUS-SCOPED-PUBLICATION',
		name: 'Scoped Status Publication Validator',
		stability: 'experimental',
		protocolState: 'LIVE_PENDING',
		risk: 'medium',
		requiresOptIn: true,
		optionalDependencies: [],
		prerequisites: [],
		supportsTextFallback: false
	},
	{
		id: 'GRP-ROLE-PERMISSION-VALIDATOR',
		name: 'Group Role & Permission Validator',
		stability: 'stable-offline',
		protocolState: 'OFFLINE_VERIFIED',
		risk: 'low',
		requiresOptIn: false,
		optionalDependencies: [],
		prerequisites: [],
		supportsTextFallback: false
	},
	{
		id: 'CALL-SIGNALING-SAFE',
		name: 'Call Signaling Parser & Explicit Reject',
		stability: 'experimental',
		protocolState: 'LIVE_PENDING',
		risk: 'low',
		requiresOptIn: true,
		optionalDependencies: [],
		prerequisites: [],
		supportsTextFallback: false,
		notes: 'Signaling only; VoIP media/WASM excluded.'
	}
]

export function createDefaultFeatureRegistry(options?: FeatureRegistryOptions): FeatureRegistry {
	return new FeatureRegistry(DEFAULT_FEATURE_DESCRIPTORS, options)
}
