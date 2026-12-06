import { createWriteStream, promises as fs } from 'fs'
import * as http from 'http'
import * as https from 'https'
import * as os from 'os'
import PQueue from 'p-queue'
import * as path from 'path'
import { Readable } from 'stream'
import { ZoBaileysError } from '../diagnostics'
import { type SafeUrlPolicy, validateAndResolveSafeMediaUrl, type ValidatedMediaTarget } from './ssrf'

export interface LinkPreviewGuardOptions extends SafeUrlPolicy {
	/**
	 * Optional `link-preview-js <=4.0.3` carries high SSRF advisories (GHSA-4gp8-rjrq-ch6q, GHSA-cpjf-6666-r8fx).
	 * Disabled by default for untrusted URLs; callers must pass `allowUnpinnedLinkPreview: true` AND pass SSRF checks.
	 */
	allowUnpinnedLinkPreview?: boolean
}

/**
 * Guard preventing unvalidated or unpinned link-preview-js invocations (HYP-004).
 */
export async function guardOptionalLinkPreviewUrl(
	rawUrl: string,
	options: LinkPreviewGuardOptions = {}
): Promise<ValidatedMediaTarget> {
	if (!options.allowUnpinnedLinkPreview) {
		throw new ZoBaileysError(
			'Optional link-preview-js URL fetching is disabled by default due to upstream SSRF advisories',
			{
				reasonCode: 'ERR_FEATURE_DISABLED',
				statusCode: 403,
				featureId: 'MED-LINK-PREVIEW-GUARD'
			}
		)
	}

	return validateAndResolveSafeMediaUrl(rawUrl, options)
}

async function pinnedHttpFetch(target: ValidatedMediaTarget, signal: AbortSignal): Promise<Response> {
	const parsed = target.url
	const isHttps = parsed.protocol === 'https:'
	const reqFn = isHttps ? https.request : http.request
	const port = parsed.port ? Number(parsed.port) : isHttps ? 443 : 80
	const hostHeader = parsed.hostname

	return new Promise<Response>((resolve, reject) => {
		const req = reqFn(
			{
				hostname: hostHeader,
				port,
				path: `${parsed.pathname}${parsed.search}`,
				method: 'GET',
				signal,
				lookup: (_hostname, _opts, cb) => {
					cb(null, target.pinnedAddress, target.family)
				},
				...(isHttps ? { servername: hostHeader } : {})
			},
			res => {
				const headers = new Headers()
				for (const [k, v] of Object.entries(res.headers)) {
					if (Array.isArray(v)) {
						for (const item of v) headers.append(k, item)
					} else if (typeof v === 'string') {
						headers.set(k, v)
					}
				}

				const status = res.statusCode ?? 502
				const body =
					status >= 300 && status < 400 ? null : (Readable.toWeb(res) as unknown as ReadableStream<Uint8Array>)
				if (status >= 300 && status < 400) {
					res.resume()
				}

				resolve(new Response(body, { status, headers }))
			}
		)
		req.on('error', reject)
		req.end()
	})
}

export interface BoundedFetchOptions extends SafeUrlPolicy {
	maxBytes?: number
	timeoutMs?: number
	maxRedirects?: number
	allowedMimePrefixes?: readonly string[]
	signal?: AbortSignal
	fetchImpl?: typeof fetch
	useTempFile?: boolean
}

export interface BoundedFetchResult {
	url: string
	mimeType: string
	bytesRead: number
	data: Buffer
}

export interface OptionalMediaCapabilities {
	sharp: boolean
	jimp: boolean
	audioDecode: boolean
	linkPreviewJs: boolean
}

const DEFAULT_MAX_BYTES = 25 * 1024 * 1024
const DEFAULT_TIMEOUT_MS = 15_000
const DEFAULT_MAX_REDIRECTS = 3

async function readStreamBounded(
	reader: ReadableStreamDefaultReader<Uint8Array> | undefined,
	maxBytes: number,
	ws: ReturnType<typeof createWriteStream> | undefined
): Promise<{ bytesRead: number; chunks: Buffer[] }> {
	const chunks: Buffer[] = []
	let bytesRead = 0
	if (!reader) {
		return { bytesRead, chunks }
	}

	try {
		while (true) {
			const { done, value } = await reader.read()
			if (done) break
			if (!value) continue

			bytesRead += value.byteLength
			if (bytesRead > maxBytes) {
				await reader.cancel().catch(() => {})
				throw new ZoBaileysError(`Media stream exceeded maxBytes ${maxBytes}`, {
					reasonCode: 'ERR_MEDIA_LIMIT',
					statusCode: 413
				})
			}

			const buf = Buffer.from(value)
			if (ws) {
				ws.write(buf)
			} else {
				chunks.push(buf)
			}
		}

		return { bytesRead, chunks }
	} catch (err) {
		ws?.destroy()
		throw err
	}
}

/**
 * Inspect magic bytes for basic image/audio/video/document MIME sanity.
 */
export function sniffMagicMime(buf: Uint8Array): string | undefined {
	if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg'
	if (buf.length >= 4 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'image/png'
	if (buf.length >= 4 && buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38) return 'image/gif'
	if (
		buf.length >= 12 &&
		buf[0] === 0x52 &&
		buf[1] === 0x49 &&
		buf[2] === 0x46 &&
		buf[3] === 0x46 &&
		buf[8] === 0x57 &&
		buf[9] === 0x45 &&
		buf[10] === 0x42 &&
		buf[11] === 0x50
	) {
		return 'image/webp'
	}

	if (buf.length >= 4 && buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46) {
		return 'application/pdf'
	}

	if (buf.length >= 4 && buf[0] === 0x4f && buf[1] === 0x67 && buf[2] === 0x67 && buf[3] === 0x53) {
		return 'audio/ogg'
	}

	if (buf.length >= 8 && buf[4] === 0x66 && buf[5] === 0x74 && buf[6] === 0x79 && buf[7] === 0x70) {
		return 'video/mp4'
	}

	return undefined
}

/**
 * Gracefully detect optional peer dependencies without throwing when absent.
 */
export async function detectOptionalMediaCapabilities(): Promise<OptionalMediaCapabilities> {
	const check = async (name: string) => {
		try {
			await import(name)
			return true
		} catch {
			return false
		}
	}

	const [sharp, jimp, audioDecode, linkPreviewJs] = await Promise.all([
		check('sharp'),
		check('jimp'),
		check('audio-decode'),
		check('link-preview-js')
	])
	return { sharp, jimp, audioDecode, linkPreviewJs }
}

/**
 * Deterministic offline RMS waveform generator (0..100 uint8 values) for MED-AUDIO-NORM-WAVEFORM
 * without requiring native audio binaries.
 */
export function computeDeterministicWaveform(
	samples: Float32Array | Int16Array | Uint8Array,
	buckets = 64
): Uint8Array {
	const count = Math.max(1, Math.min(128, Math.floor(buckets)))
	const out = new Uint8Array(count)
	if (samples.length === 0) {
		return out
	}

	const isInt16 = samples instanceof Int16Array
	const isUint8 = samples instanceof Uint8Array
	const rawAmps = new Float64Array(count)
	let maxAmp = 0

	for (let b = 0; b < count; b++) {
		const start = Math.floor((b * samples.length) / count)
		const end = Math.max(start + 1, Math.floor(((b + 1) * samples.length) / count))
		let sumSq = 0
		for (let i = start; i < end && i < samples.length; i++) {
			let v = samples[i]!
			if (isInt16) v /= 32768
			else if (isUint8) v = (v - 128) / 128
			sumSq += v * v
		}

		const rms = Math.sqrt(sumSq / Math.max(1, end - start))
		rawAmps[b] = rms
		if (rms > maxAmp) maxAmp = rms
	}

	if (maxAmp === 0) return out
	for (let b = 0; b < count; b++) {
		out[b] = Math.min(100, Math.max(0, Math.round((rawAmps[b]! / maxAmp) * 100)))
	}

	return out
}

/**
 * Bounded concurrency queue + SSRF-safe streaming media fetcher with guaranteed temp-file cleanup.
 */
export class BoundedMediaFetcher {
	private readonly queue: PQueue

	constructor(concurrency = 4) {
		this.queue = new PQueue({ concurrency: Math.max(1, concurrency) })
	}

	get pendingCount(): number {
		return this.queue.pending + this.queue.size
	}

	async fetch(rawUrl: string, options: BoundedFetchOptions = {}): Promise<BoundedFetchResult> {
		const maxBytes = Math.max(1, options.maxBytes ?? DEFAULT_MAX_BYTES)
		const timeoutMs = Math.max(1, options.timeoutMs ?? DEFAULT_TIMEOUT_MS)
		const maxRedirects = Math.max(0, options.maxRedirects ?? DEFAULT_MAX_REDIRECTS)
		const fetchImpl = options.fetchImpl ?? globalThis.fetch

		const result = await this.queue.add(async () => {
			let currentUrl = rawUrl
			let response: Response | undefined
			const controller = new AbortController()
			const onParentAbort = () => controller.abort(options.signal?.reason)
			if (options.signal) {
				if (options.signal.aborted) {
					controller.abort(options.signal.reason)
				} else {
					options.signal.addEventListener('abort', onParentAbort, { once: true })
				}
			}

			const timer = setTimeout(() => {
				controller.abort(
					new ZoBaileysError(`Media fetch timed out after ${timeoutMs}ms`, {
						reasonCode: 'ERR_MEDIA_TIMEOUT',
						statusCode: 408
					})
				)
			}, timeoutMs)

			let tmpDir: string | undefined
			try {
				for (let hop = 0; hop <= maxRedirects; hop++) {
					const target = await validateAndResolveSafeMediaUrl(currentUrl, options)
					const safeUrl = target.url
					response = options.fetchImpl
						? await fetchImpl(safeUrl.toString(), {
								method: 'GET',
								redirect: 'manual',
								signal: controller.signal
							})
						: await pinnedHttpFetch(target, controller.signal)

					if (response.status >= 300 && response.status < 400) {
						const loc = response.headers.get('location')
						await response.body?.cancel().catch(() => {})
						if (!loc) {
							throw new ZoBaileysError(`Redirect (${response.status}) without Location header`, {
								reasonCode: 'ERR_SSRF_BLOCKED',
								statusCode: 400
							})
						}

						if (hop === maxRedirects) {
							throw new ZoBaileysError(`Exceeded max redirects (${maxRedirects})`, {
								reasonCode: 'ERR_SSRF_BLOCKED',
								statusCode: 403
							})
						}

						currentUrl = new URL(loc, safeUrl).toString()
						continue
					}

					break
				}

				if (!response?.ok) {
					throw new ZoBaileysError(`Media fetch failed with HTTP ${response?.status ?? 0}`, {
						reasonCode: 'ERR_MEDIA_LIMIT',
						statusCode: response?.status || 502
					})
				}

				const declaredLen = Number(response.headers.get('content-length'))
				if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
					await response.body?.cancel().catch(() => {})
					throw new ZoBaileysError(`Declared Content-Length ${declaredLen} exceeds maxBytes ${maxBytes}`, {
						reasonCode: 'ERR_MEDIA_LIMIT',
						statusCode: 413
					})
				}

				const headerMime = (response.headers.get('content-type') || 'application/octet-stream')
					.split(';')[0]!
					.trim()
					.toLowerCase()
				if (
					options.allowedMimePrefixes?.length &&
					!options.allowedMimePrefixes.some(p => headerMime.startsWith(p.toLowerCase()))
				) {
					await response.body?.cancel().catch(() => {})
					throw new ZoBaileysError(`Disallowed MIME type: ${headerMime}`, {
						reasonCode: 'ERR_MEDIA_LIMIT',
						statusCode: 415
					})
				}

				const reader = response.body?.getReader()
				let tmpFile: string | undefined
				let ws: ReturnType<typeof createWriteStream> | undefined

				if (options.useTempFile) {
					tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'zobaileys-media-'))
					tmpFile = path.join(tmpDir, 'payload.bin')
					ws = createWriteStream(tmpFile, { mode: 0o600 })
				}

				const { bytesRead, chunks } = await readStreamBounded(reader, maxBytes, ws)

				if (ws && tmpFile) {
					await new Promise<void>((resolve, reject) => {
						ws.on('error', reject)
						ws.end(() => resolve())
					})
					const fileData = await fs.readFile(tmpFile)
					return {
						url: currentUrl,
						mimeType: sniffMagicMime(fileData) ?? headerMime,
						bytesRead,
						data: fileData
					}
				}

				const data = Buffer.concat(chunks)
				return {
					url: currentUrl,
					mimeType: sniffMagicMime(data) ?? headerMime,
					bytesRead,
					data
				}
			} catch (err) {
				if (err instanceof ZoBaileysError) {
					throw err
				}

				if (controller.signal.aborted && controller.signal.reason instanceof ZoBaileysError) {
					throw controller.signal.reason
				}

				throw new ZoBaileysError(`Bounded media fetch failed: ${(err as Error)?.message ?? String(err)}`, {
					reasonCode: controller.signal.aborted ? 'ERR_MEDIA_TIMEOUT' : 'ERR_MEDIA_LIMIT',
					statusCode: controller.signal.aborted ? 408 : 502,
					cause: err
				})
			} finally {
				clearTimeout(timer)
				options.signal?.removeEventListener('abort', onParentAbort)
				if (tmpDir) {
					await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {})
				}
			}
		})
		if (!result) {
			throw new ZoBaileysError('Bounded media fetch returned empty queue result', {
				reasonCode: 'ERR_MEDIA_LIMIT',
				statusCode: 500
			})
		}

		return result
	}
}
