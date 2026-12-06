import type { GroupMetadata, GroupParticipant } from '../../Types'
import { areJidsSameUser, isJidGroup } from '../../WABinary'
import { ZoBaileysError } from '../diagnostics'

export type GroupMemberRole = 'superadmin' | 'admin' | 'member' | 'none'

export type GroupAdminAction =
	| 'update-subject'
	| 'update-description'
	| 'participants-add'
	| 'participants-remove'
	| 'participants-promote'
	| 'participants-demote'
	| 'toggle-announce'
	| 'link-community-subgroup'

export function getParticipantRole(
	metadata: Pick<GroupMetadata, 'owner' | 'participants'>,
	userJid: string
): GroupMemberRole {
	if (metadata.owner && areJidsSameUser(metadata.owner, userJid)) {
		return 'superadmin'
	}

	const participant: GroupParticipant | undefined = metadata.participants.find(p => areJidsSameUser(p.id, userJid))
	if (!participant) {
		return 'none'
	}

	if (participant.admin === 'superadmin') return 'superadmin'
	if (participant.admin === 'admin') return 'admin'
	return 'member'
}

export function canPerformGroupAction(
	metadata: Pick<GroupMetadata, 'id' | 'owner' | 'participants' | 'restrict' | 'isCommunity'>,
	actorJid: string,
	action: GroupAdminAction
): boolean {
	if (!isJidGroup(metadata.id)) {
		return false
	}

	const role = getParticipantRole(metadata, actorJid)
	if (role === 'none') {
		return false
	}

	if (role === 'superadmin') {
		return true
	}

	if (role === 'admin') {
		return action !== 'link-community-subgroup' || Boolean(metadata.isCommunity)
	}

	// Non-admin member: only allowed to edit subject/description if group is unrestricted
	if ((action === 'update-subject' || action === 'update-description') && !metadata.restrict) {
		return true
	}

	return false
}

export function assertGroupRolePermission(
	metadata: Pick<GroupMetadata, 'id' | 'owner' | 'participants' | 'restrict' | 'isCommunity'>,
	actorJid: string,
	action: GroupAdminAction
): void {
	if (!canPerformGroupAction(metadata, actorJid, action)) {
		throw new ZoBaileysError(`Actor lacks permission for group action "${action}"`, {
			reasonCode: 'ERR_PERMISSION_DENIED',
			statusCode: 403,
			details: { groupId: metadata.id, action }
		})
	}
}
