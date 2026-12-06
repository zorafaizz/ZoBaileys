import { lookup } from 'dns/promises'
import { isIP } from 'net'
import { ZoBaileysError } from '../diagnostics'

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string; family: number }>>

export interface SafeUrlPolicy {
	allowHttp?: boolean
	allowedHosts?: readonly string[]
	blockedHosts?: readonly string[]
	dnsLookup?: DnsLookupFn
}

function ipv4ToInt(ip: string): number {
	const parts = ip.split('.').map(n => Number(n))
	if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) {
		return -1
	}

	return (((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!) >>> 0
}

function inCidrV4(ipInt: number, base: string, prefixLen: number): boolean {
	const baseInt = ipv4ToInt(base)
	if (ipInt < 0 || baseInt < 0) return false
	const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0
	return (ipInt & mask) === (baseInt & mask)
}

export function isPrivateOrReservedIp(ipRaw: string): boolean {
	const ip = ipRaw.trim().toLowerCase()
	const ver = isIP(ip)
	if (ver === 4) {
		const n = ipv4ToInt(ip)
		if (n < 0) return true
		return (
			inCidrV4(n, '0.0.0.0', 8) || // "this" network
			inCidrV4(n, '10.0.0.0', 8) || // RFC1918
			inCidrV4(n, '100.64.0.0', 10) || // CGNAT
			inCidrV4(n, '127.0.0.0', 8) || // Loopback
			inCidrV4(n, '169.254.0.0', 16) || // Link-local & cloud metadata (169.254.169.254)
			inCidrV4(n, '172.16.0.0', 12) || // RFC1918
			inCidrV4(n, '192.0.0.0', 24) || // IETF protocol assignments
			inCidrV4(n, '192.0.2.0', 24) || // TEST-NET-1
			inCidrV4(n, '192.168.0.0', 16) || // RFC1918
			inCidrV4(n, '198.18.0.0', 15) || // Benchmarking
			inCidrV4(n, '198.51.100.0', 24) || // TEST-NET-2
			inCidrV4(n, '203.0.113.0', 24) || // TEST-NET-3
			inCidrV4(n, '224.0.0.0', 4) || // Multicast
			inCidrV4(n, '240.0.0.0', 4) // Reserved / broadcast
		)
	}

	if (ver === 6) {
		// Unspecified (::), loopback (::1)
		if (ip === '::' || ip === '::1') {
			return true
		}

		// IPv4-mapped IPv6 ::ffff:a.b.c.d
		if (ip.startsWith('::ffff:')) {
			const tail = ip.slice('::ffff:'.length)
			if (isIP(tail) === 4) {
				return isPrivateOrReservedIp(tail)
			}

			// Hex-encoded IPv4-mapped ::ffff:7f00:1
			const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail)
			if (hexMatch) {
				const hi = parseInt(hexMatch[1]!, 16)
				const lo = parseInt(hexMatch[2]!, 16)
				const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`
				return isPrivateOrReservedIp(v4)
			}
		}

		// Unique local (fc00::/7), link-local (fe80::/10), multicast (ff00::/8)
		const firstHex = ip.split(':')[0] || ''
		const firstWord = parseInt(firstHex.padStart(1, '0'), 16)
		if (!Number.isNaN(firstWord)) {
			if ((firstWord & 0xfe00) === 0xfc00) return true // fc00::/7
			if ((firstWord & 0xffc0) === 0xfe80) return true // fe80::/10
			if ((firstWord & 0xff00) === 0xff00) return true // ff00::/8
		}

		return false
	}

	return true
}

const defaultDnsLookup: DnsLookupFn = async hostname => {
	const res = await lookup(hostname, { all: true, verbatim: true })
	return res.map(r => ({ address: r.address, family: r.family }))
}

export interface ValidatedMediaTarget {
	url: URL
	pinnedAddress: string
	family: 4 | 6
}

/**
 * Validate URL scheme, hostname policy, literal IP ranges, and DNS resolution targets against SSRF,
 * returning both parsed URL and pinned IP target so callers avoid DNS-rebinding TOCTOU windows.
 */
export async function validateAndResolveSafeMediaUrl(
	rawUrl: string,
	policy: SafeUrlPolicy = {}
): Promise<ValidatedMediaTarget> {
	let parsed: URL
	try {
		parsed = new URL(rawUrl)
	} catch {
		throw new ZoBaileysError(`Invalid URL: ${rawUrl}`, {
			reasonCode: 'ERR_SSRF_BLOCKED',
			statusCode: 400
		})
	}

	const protocol = parsed.protocol.toLowerCase()
	if (protocol !== 'https:' && !(policy.allowHttp && protocol === 'http:')) {
		throw new ZoBaileysError(`Blocked URL protocol: ${protocol}`, {
			reasonCode: 'ERR_SSRF_BLOCKED',
			statusCode: 403
		})
	}

	if (parsed.username || parsed.password) {
		throw new ZoBaileysError('Credentials in media URLs are rejected', {
			reasonCode: 'ERR_SSRF_BLOCKED',
			statusCode: 403
		})
	}

	const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '')
	if (!hostname || hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local')) {
		throw new ZoBaileysError(`Blocked local hostname: ${hostname}`, {
			reasonCode: 'ERR_SSRF_BLOCKED',
			statusCode: 403
		})
	}

	if (policy.blockedHosts?.some(h => hostname === h.toLowerCase() || hostname.endsWith(`.${h.toLowerCase()}`))) {
		throw new ZoBaileysError(`Hostname is explicitly blocked: ${hostname}`, {
			reasonCode: 'ERR_SSRF_BLOCKED',
			statusCode: 403
		})
	}

	if (
		policy.allowedHosts &&
		policy.allowedHosts.length > 0 &&
		!policy.allowedHosts.some(h => hostname === h.toLowerCase() || hostname.endsWith(`.${h.toLowerCase()}`))
	) {
		throw new ZoBaileysError(`Hostname is not in allowedHosts: ${hostname}`, {
			reasonCode: 'ERR_SSRF_BLOCKED',
			statusCode: 403
		})
	}

	const ipVer = isIP(hostname)
	if (ipVer !== 0) {
		if (isPrivateOrReservedIp(hostname)) {
			throw new ZoBaileysError(`Blocked private or reserved IP literal: ${hostname}`, {
				reasonCode: 'ERR_SSRF_BLOCKED',
				statusCode: 403
			})
		}

		return { url: parsed, pinnedAddress: hostname, family: ipVer === 6 ? 6 : 4 }
	}

	const resolver = policy.dnsLookup ?? defaultDnsLookup
	const records = await resolver(hostname)
	if (!records || records.length === 0) {
		throw new ZoBaileysError(`DNS resolution returned no addresses for ${hostname}`, {
			reasonCode: 'ERR_SSRF_BLOCKED',
			statusCode: 403
		})
	}

	for (const rec of records) {
		if (isPrivateOrReservedIp(rec.address)) {
			throw new ZoBaileysError(`DNS resolved to private/reserved IP (${rec.address}) for ${hostname}`, {
				reasonCode: 'ERR_SSRF_BLOCKED',
				statusCode: 403
			})
		}
	}

	const first = records[0]!
	const resolvedVer = isIP(first.address)
	return {
		url: parsed,
		pinnedAddress: first.address,
		family: resolvedVer === 6 ? 6 : 4
	}
}

/**
 * Validate URL scheme, hostname policy, literal IP ranges, and DNS resolution targets against SSRF.
 */
export async function validateSafeMediaUrl(rawUrl: string, policy: SafeUrlPolicy = {}): Promise<URL> {
	const resolved = await validateAndResolveSafeMediaUrl(rawUrl, policy)
	return resolved.url
}
