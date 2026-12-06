import { createZoBaileys } from '../src'

async function main() {
	const wa = await createZoBaileys({
		sessionId: 'quickstart-bot',
		auth: { type: 'atomic-file', dir: './zobaileys_auth' },
		logging: { level: 'warn', redact: true }
	})

	wa.on('qr', qr => {
		console.log('\nScan this QR string in WhatsApp -> Linked Devices:\n')
		console.log(qr)
	})

	wa.on('ready', user => {
		console.log(`Connected as ${user.name ?? user.id}`)
	})

	wa.on('disconnected', info => {
		console.log(`Disconnected (status=${info.statusCode ?? 'unknown'}, reconnecting=${info.shouldReconnect})`)
	})

	wa.on('message', async ctx => {
		if (ctx.fromMe || !ctx.text) return

		const cmd = ctx.text.trim().toLowerCase()
		if (cmd === '!ping') {
			await ctx.typing(600)
			await ctx.reply('pong! ZoBaileys is online.')
			await ctx.react('⚡')
		} else if (cmd === '!help') {
			await ctx.reply(['*ZoBaileys Quickstart Bot*', '- `!ping` — health check + reaction', '- `!help` — show commands'].join('\n'))
		}
	})

	await wa.connect()
}

main().catch(err => {
	console.error('Fatal quickstart error:', err)
	process.exit(1)
})
