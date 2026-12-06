import { createZoBaileys } from '../src'

async function main() {
	const phoneNumber = (process.env.WA_PHONE_NUMBER ?? '').replace(/\D/g, '')
	if (!phoneNumber) {
		console.error('Set WA_PHONE_NUMBER in international format (digits only), e.g.:')
		console.error('  WA_PHONE_NUMBER=15551234567 npm run example:pairing')
		process.exit(1)
	}

	const wa = await createZoBaileys({
		sessionId: 'pairing-code-demo',
		auth: { type: 'atomic-file', dir: './zobaileys_auth' },
		pairing: { mode: 'code', phoneNumber },
		logging: { level: 'warn', redact: true }
	})

	wa.on('pairing-code', code => {
		console.log('\nEnter this 8-character code in WhatsApp -> Linked Devices -> Link with phone number:')
		console.log(`  ${code}\n`)
	})

	wa.on('ready', user => console.log('Linked and ready:', user.id))
	wa.on('error', err => console.error('Client error:', err.message))

	await wa.connect()
}

main().catch(err => {
	console.error(err)
	process.exit(1)
})
