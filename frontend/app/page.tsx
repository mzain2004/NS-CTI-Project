'use client'

import Link from 'next/link'
import type { AnalysisResult } from '@shared/types'
import { ExampleNotice, Result, Risk } from '@/components/bits'
import Gel from '@/components/Gel'
import Upload from '@/components/Upload'
import { listAnalyses } from '@/lib/api'
import { dateTime } from '@/lib/format'
import { useApi } from '@/lib/useApi'
import { isExample, riskOf, RISKS, RISK_NAMES } from '@/lib/samples'

function summary(analyses: AnalysisResult[]): string {
  const counts = RISKS.map((risk) => [RISK_NAMES[risk].toLowerCase(), analyses.filter((item) => riskOf(item) === risk).length] as const)
  const rated = counts.filter(([, count]) => count).map(([name, count]) => `${count} ${name}`)
  return `${analyses.length} ${analyses.length === 1 ? 'file' : 'files'}${rated.length ? `: ${rated.join(', ')} risk` : ''}`
}

export default function FilesPage() {
  const analyses = useApi(listAnalyses)
  return (
    <>
      <Upload />
      <h1>Analysed files</h1>
      <Result from={analyses}>
        {(list) => (
          <>
            {list.some((item) => isExample(item.analysis_id)) && <ExampleNotice what="files" />}
            <p className="quiet">{summary(list)}</p>
            <ul className="files">
              {list.map((item) => (
                <li key={item.analysis_id}>
                  <Link href={`/analysis/${item.analysis_id}`}>
                    <Gel hash={item.analysis_id} />
                    <strong>{item.file_name}</strong>
                    <span>{item.groq_analysis?.malware_family ?? 'No AI analysis'}</span>
                    <span>{item.virustotal ? `${item.virustotal.detection_ratio} engines` : 'Not on VirusTotal'}</span>
                    <time dateTime={item.created_at}>{dateTime(item.created_at)}</time>
                    <Risk level={riskOf(item)} />
                  </Link>
                </li>
              ))}
            </ul>
          </>
        )}
      </Result>
    </>
  )
}
