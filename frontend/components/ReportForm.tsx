'use client'

import { useState } from 'react'
import type { ReportLinks } from '@shared/types'
import { makeReport } from '@/lib/api'

export function Downloads({ report }: { report: ReportLinks }) {
  return (
    <span className="downloads">
      {report.pdf_url && <a href={report.pdf_url}>PDF</a>}
      <a href={report.json_url}>JSON</a>
      <a href={report.ioc_url}>Indicators</a>
    </span>
  )
}

export default function ReportForm({ analysisId }: { analysisId: string }) {
  const [report, setReport] = useState<ReportLinks | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [working, setWorking] = useState(false)

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const analyst = String(new FormData(event.currentTarget).get('analyst')).trim()
    setWorking(true)
    setError(null)
    try {
      setReport(await makeReport(analysisId, analyst))
    } catch (reason) {
      setError((reason as Error).message)
    }
    setWorking(false)
  }

  return (
    <form className="inline-form" onSubmit={submit}>
      <label>Analyst <input name="analyst" required maxLength={80} autoComplete="name" /></label>
      <button className="button" disabled={working}>{working ? 'Making report' : 'Make report'}</button>
      {report && <p role="status">Your report is ready: <Downloads report={report} /></p>}
      {error && <p className="problem" role="alert">{error}</p>}
    </form>
  )
}
