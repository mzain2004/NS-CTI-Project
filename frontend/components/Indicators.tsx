'use client'

import { useState } from 'react'
import type { IoCs } from '@shared/types'
import BlockButton from './BlockButton'

const KINDS: [keyof IoCs, string][] = [
  ['ips', 'IP addresses'],
  ['domains', 'Domains'],
  ['urls', 'Web addresses'],
  ['hashes', 'File hashes'],
  ['file_paths', 'File paths'],
  ['registry_keys', 'Registry keys'],
  ['mutexes', 'Mutexes'],
]

export default function Indicators({ iocs, analysisId, family }: { iocs: IoCs; analysisId: string; family: string }) {
  const [copied, setCopied] = useState('')
  const found = KINDS.filter(([kind]) => iocs[kind]?.length)
  if (!found.length) return <p>None were found.</p>

  async function copyAll() {
    try {
      await navigator.clipboard.writeText(found.flatMap(([kind]) => iocs[kind]).join('\n'))
      setCopied('Copied')
    } catch {
      setCopied('Copying needs HTTPS. Select the text instead.')
    }
  }

  return (
    <>
      <dl className="indicators">
        {found.map(([kind, name]) => (
          <div key={kind}>
            <dt>{name}</dt>
            {iocs[kind].map((value) => (
              <dd key={value}>
                <code>{value}</code>
                {kind === 'ips' && <BlockButton ip={value} reason={`Contacted by ${family}`} analysisId={analysisId} />}
              </dd>
            ))}
          </div>
        ))}
      </dl>
      <p className="actions">
        <button type="button" className="button quiet-button" onClick={copyAll}>Copy all</button>
        <span role="status">{copied}</span>
      </p>
    </>
  )
}
