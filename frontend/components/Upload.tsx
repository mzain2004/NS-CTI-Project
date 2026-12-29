'use client'

import { useRouter } from 'next/navigation'
import { useEffect, useRef, useState } from 'react'
import { analyzeFile } from '@/lib/api'
import { duration, fileSize } from '@/lib/format'

const LIMIT = 100 * 1024 * 1024 // nginx.conf refuses larger uploads

export default function Upload() {
  const router = useRouter()
  const input = useRef<HTMLInputElement>(null)
  const [file, setFile] = useState<File | null>(null)
  const [seconds, setSeconds] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const [over, setOver] = useState(false)

  useEffect(() => {
    if (!file) return
    const started = Date.now()
    const timer = setInterval(() => setSeconds((Date.now() - started) / 1000), 1000)
    return () => clearInterval(timer)
  }, [file])

  async function analyze(chosen: File | undefined) {
    if (!chosen || file) return
    setError(null)
    if (chosen.size > LIMIT) {
      setError(`${chosen.name} is ${fileSize(chosen.size)}. Files can be up to 100 MB.`)
      return
    }
    setSeconds(0)
    setFile(chosen)
    try {
      const analysis = await analyzeFile(chosen)
      router.push(`/analysis/${analysis.analysis_id}`)
    } catch (reason) {
      setError((reason as Error).message)
      setFile(null)
    }
  }

  return (
    <section
      className={over ? 'upload over' : 'upload'}
      onDragOver={(event) => {
        event.preventDefault()
        setOver(true)
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(event) => {
        event.preventDefault()
        setOver(false)
        analyze(event.dataTransfer.files[0])
      }}
    >
      {file ? (
        <div role="status">
          <h2>Analysing {file.name}</h2>
          <p>This usually takes a minute or two. Keep this page open.</p>
          <p className="elapsed" aria-hidden="true">{duration(seconds)}</p>
        </div>
      ) : (
        <>
          <h2>Drop a suspicious file here</h2>
          <p>It is inspected, never opened on your computer. Its hash is looked up on VirusTotal.</p>
          <button type="button" className="button" onClick={() => input.current?.click()}>Choose a file</button>
          <input
            ref={input}
            type="file"
            hidden
            aria-label="File to analyse"
            onChange={(event) => {
              analyze(event.target.files?.[0])
              event.target.value = ''
            }}
          />
        </>
      )}
      {error && <p className="problem" role="alert">{error}</p>}
    </section>
  )
}
