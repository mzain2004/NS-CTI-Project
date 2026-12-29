'use client'

import { useRef, useState } from 'react'
import { blockAddress } from '@/lib/api'

/** Asks before it changes the firewall, then shows what the firewall answered. */
export default function BlockButton({ ip, reason, analysisId = null }: { ip: string; reason: string; analysisId?: string | null }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [state, setState] = useState<'ready' | 'working' | 'blocked'>('ready')
  const [error, setError] = useState<string | null>(null)

  async function block() {
    setState('working')
    setError(null)
    try {
      await blockAddress({ ip, reason, analysis_id: analysisId })
      setState('blocked')
      dialog.current?.close()
    } catch (problem) {
      setError((problem as Error).message)
      setState('ready')
    }
  }

  if (state === 'blocked') return <span className="done" role="status">Blocked</span>

  return (
    <>
      <button type="button" className="link" aria-label={`Block ${ip}`} onClick={() => dialog.current?.showModal()}>Block</button>
      <dialog ref={dialog} aria-label={`Block ${ip}`} onClose={() => setError(null)}>
        <h2>Block {ip}?</h2>
        <p>pfSense will refuse all traffic from this address. To unblock it, delete the rule in pfSense.</p>
        {error && <p className="problem" role="alert">{error}</p>}
        <p className="actions">
          <button type="button" className="button danger" disabled={state === 'working'} onClick={block}>
            {state === 'working' ? 'Blocking' : 'Block address'}
          </button>
          <button type="button" className="button quiet-button" onClick={() => dialog.current?.close()}>Cancel</button>
        </p>
      </dialog>
    </>
  )
}
