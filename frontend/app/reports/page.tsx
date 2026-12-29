'use client'

import Link from 'next/link'
import { useState } from 'react'
import type { Report } from '@shared/types'
import { Result, Risk } from '@/components/bits'
import { Downloads } from '@/components/ReportForm'
import { deleteReport, listReports } from '@/lib/api'
import { dateTime } from '@/lib/format'
import { useApi } from '@/lib/useApi'

export default function ReportsPage() {
  const reports = useApi(listReports)
  const [error, setError] = useState<string | null>(null)

  async function remove(report: Report) {
    if (!window.confirm(`Delete the report on ${report.file_name ?? 'this file'}? The analysis stays.`)) return
    setError(null)
    try {
      await deleteReport(report.report_id)
      reports.reload()
    } catch (reason) {
      setError((reason as Error).message)
    }
  }

  return (
    <>
      <h1>Reports</h1>
      {error && <p className="problem" role="alert">{error}</p>}
      <Result from={reports}>
        {(list) => list.length ? (
          <ul className="reports">
            {list.map((report) => (
              <li key={report.report_id}>
                <h2>{report.analysis_id ? <Link href={`/analysis/${report.analysis_id}`}>{report.file_name}</Link> : 'Unreadable report'}</h2>
                <Risk level={report.risk_level} />
                <time dateTime={report.generated_at}>{dateTime(report.generated_at)}</time>
                <Downloads report={report} />
                <button type="button" className="link" onClick={() => remove(report)}>Delete</button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="lead">No reports yet. Open <Link href="/">an analysed file</Link> and choose Make report.</p>
        )}
      </Result>
    </>
  )
}
