import makeWASocket, { DisconnectReason, fetchLatestBaileysVersion, useMultiFileAuthState } from '../src'

/**
 * Demonstrates 100% upstream-compatible low-level `makeWASocket` usage
 * if you already have a Baileys v6/v7 bot and want a drop-in migration.
 */
async function main() {
	const { state, saveCreds } = await useMultiFileAuthState('./baileys_auth_info')
	const { version } = await fetchLatestBaileysVersion()

	const sock = makeWASocket({
		version,
		auth: state
	})

	sock.ev.on('creds.update', saveCreds)
	sock.ev.on('connection.update', ({ connection, lastDisconnect, qr }) => {
		if (qr) {
			console.log('QR received:', qr)
		}

		if (connection === 'open') {
			console.log('Low-level socket connected:', sock.user?.id)
		}

		if (connection === 'close') {
			const statusCode = (lastDisconnect?.error as { output?: { statusCode?: number } } | undefined)?.output
				?.statusCode
			const shouldReconnect = statusCode !== DisconnectReason.loggedOut
			console.log('Connection closed:', statusCode, 'shouldReconnect:', shouldReconnect)
			if (shouldReconnect) {
				void main()
			}
		}
	})

	sock.ev.on('messages.upsert', async ({ messages }) => {
		const msg = messages[0]
		if (!msg?.message || msg.key.fromMe || !msg.key.remoteJid) return
		const text = msg.message.conversation || msg.message.extendedTextMessage?.text
		if (text === '!rawping') {
			await sock.sendMessage(msg.key.remoteJid, { text: 'raw pong!' }, { quoted: msg })
		}
	})
}

main().catch(err => {
	console.error(err)
	process.exit(1)
})
