'use client'

import { useRouter } from 'next/navigation'
import { useState } from 'react'
import type { CowrieSample } from '@shared/types'
import { ExampleNotice, Result } from '@/components/bits'
import BlockButton from '@/components/BlockButton'
import { analyzeCaught, listCaught, listSessions } from '@/lib/api'
import { dateTime, duration, fileSize } from '@/lib/format'
import { isExample } from '@/lib/samples'
import { useApi } from '@/lib/useApi'

export default function HoneypotPage() {
  const sessions = useApi(listSessions)
  const caught = useApi(listCaught)
  return (
    <>
      <h1>Honeypot</h1>
      <p className="lead">A fake server that lets attackers in and writes down what they do.</p>
      <h2>Files it caught</h2>
      <Result from={caught}>
        {(files) => files.length ? <Caught files={files} /> : <p>None yet. When an attacker downloads something, it lands here, ready to analyse.</p>}
      </Result>
      <h2>Visits</h2>
      <Result from={sessions}>
        {(list) => (
          <>
            {list.some((session) => isExample(session.session_id)) && <ExampleNotice what="visits" />}
            {!list.length && <p>Nobody has come by yet.</p>}
            <ul className="visits">
              {list.map((session) => (
                <li key={session.session_id}>
                  <header>
                    <h3>{session.src_ip}</h3>
                    <BlockButton ip={session.src_ip} reason="Attacked the honeypot" />
                    <p>{session.country && `${session.country}. `}{dateTime(session.timestamp)}, for {duration(session.duration_seconds)}</p>
                  </header>
                  <div>
                    <p>Tried <code>{session.username ?? 'no name'}</code> with <code>{session.password ?? 'no password'}</code> over {session.protocol.toUpperCase()}</p>
                    {session.commands.length > 0 && <pre aria-label="Commands typed">{session.commands.join('\n')}</pre>}
                  </div>
                </li>
              ))}
            </ul>
          </>
        )}
      </Result>
    </>
  )
}

function Caught({ files }: { files: CowrieSample[] }) {
  const router = useRouter()
  const [working, setWorking] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  async function analyze(file: CowrieSample) {
    setWorking(file.full_path)
    setError(null)
    try {
      const analysis = await analyzeCaught(file)
      router.push(`/analysis/${analysis.analysis_id}`)
    } catch (reason) {
      setError((reason as Error).message)
      setWorking(null)
    }
  }

  return (
    <>
      {error && <p className="problem" role="alert">{error}</p>}
      <ul className="rows">
        {files.map((file) => (
          <li key={file.full_path}>
            <code>{file.filename}</code>
            <span>{fileSize(file.size)}, {dateTime(file.modified_at)}</span>
            <button type="button" className="button" disabled={working !== null} onClick={() => analyze(file)}>
              {working === file.full_path ? 'Analysing' : 'Analyse'}
            </button>
          </li>
        ))}
      </ul>
    </>
  )
}
