'use client'

import { useState } from 'react'
import { blockAddress } from '@/lib/api'

export default function FirewallPage() {
  const [working, setWorking] = useState(false)
  const [blocked, setBlocked] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const fields = new FormData(form)
    setWorking(true)
    setError(null)
    try {
      const { ip } = await blockAddress({ ip: String(fields.get('ip')).trim(), reason: String(fields.get('reason')).trim(), analysis_id: null })
      setBlocked((list) => [ip, ...list])
      form.reset()
    } catch (reason) {
      setError((reason as Error).message)
    }
    setWorking(false)
  }

  return (
    <>
      <h1>Firewall</h1>
      <p className="lead">Block an address in pfSense. It takes effect at once, for all traffic from that address.</p>
      <form className="inline-form" onSubmit={submit}>
        <label>IP address <input name="ip" required inputMode="text" autoComplete="off" spellCheck={false} placeholder="203.0.113.42" /></label>
        <label>Reason <input name="reason" required maxLength={200} /></label>
        <button className="button danger" disabled={working}>{working ? 'Blocking' : 'Block address'}</button>
        {error && <p className="problem" role="alert">{error}</p>}
      </form>
      <div role="status">
        {blocked.length > 0 && (
          <>
            <h2>Blocked just now</h2>
            <ul className="plain-list">{blocked.map((ip) => <li key={ip}><code>{ip}</code></li>)}</ul>
          </>
        )}
      </div>
      <p className="notice">The full list of rules is in pfSense, under Firewall, Rules, WAN. You can also unblock an address there.</p>
    </>
  )
}
