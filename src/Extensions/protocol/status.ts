import { isJidStatusBroadcast, isLidUser, isPnUser, jidNormalizedUser } from '../../WABinary'
import { ZoBaileysError } from '../diagnostics'
import type { FeatureRegistry } from '../registry'

export interface StatusPublicationSpec {
	destinationJid: string
	recipients: readonly string[]
	maxRecipients?: number
}

/**
 * Validate scoped status publication targets before sending (`status@broadcast`).
 */
export function validateStatusPublication(
	spec: StatusPublicationSpec,
	registry?: FeatureRegistry
): { destinationJid: string; normalizedRecipients: string[] } {
	registry?.assertEnabled('CH-STATUS-SCOPED-PUBLICATION')
	if (!isJidStatusBroadcast(spec.destinationJid)) {
		throw new ZoBaileysError('Status publication requires status@broadcast destination', {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const maxRecipients = spec.maxRecipients ?? 1000
	if (spec.recipients.length === 0 || spec.recipients.length > maxRecipients) {
		throw new ZoBaileysError(`Status recipients must be 1..${maxRecipients}`, {
			reasonCode: 'ERR_VALIDATION',
			statusCode: 400
		})
	}

	const normalizedSet = new Set<string>()
	for (const r of spec.recipients) {
		const norm = jidNormalizedUser(r)
		if (!isPnUser(norm) && !isLidUser(norm)) {
			throw new ZoBaileysError('Status recipient must be a valid PN or LID user JID', {
				reasonCode: 'ERR_IDENTITY_INVALID_JID',
				statusCode: 400
			})
		}

		normalizedSet.add(norm)
	}

	return {
		destinationJid: spec.destinationJid,
		normalizedRecipients: [...normalizedSet]
	}
}
