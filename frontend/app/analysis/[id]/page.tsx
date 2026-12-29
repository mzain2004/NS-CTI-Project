'use client'

import { useParams } from 'next/navigation'
import { useCallback } from 'react'
import type { AnalysisResult, GroqAnalysis, StaticAnalysis, VirusTotalResult } from '@shared/types'
import { ExampleNotice, Result, Risk } from '@/components/bits'
import Gel from '@/components/Gel'
import Indicators from '@/components/Indicators'
import ReportForm from '@/components/ReportForm'
import { getAnalysis } from '@/lib/api'
import { dateTime, fileSize } from '@/lib/format'
import { byTactic, isExample } from '@/lib/samples'
import { useApi } from '@/lib/useApi'

export default function AnalysisPage() {
  const { id } = useParams<{ id: string }>()
  const analysis = useApi(useCallback(() => getAnalysis(id), [id]))
  return <Result from={analysis}>{(data) => <Analysis data={data} />}</Result>
}

function Analysis({ data }: { data: AnalysisResult }) {
  const { groq_analysis: ai, virustotal: vt, static_analysis: file } = data
  return (
    <article>
      <Gel hash={data.analysis_id} large />
      <header className="file-title">
        <h1>{data.file_name}</h1>
        <Risk level={ai?.risk_level ?? null} />
      </header>
      {isExample(data.analysis_id) && <ExampleNotice what="results" />}
      {data.error && <p className="problem">{data.error}</p>}
      {ai ? <Findings ai={ai} id={data.analysis_id} /> : (
        <p className="notice">There is no AI analysis of this file. It needs a Groq key on the server.</p>
      )}
      <Section title="VirusTotal">{vt ? <Engines vt={vt} /> : <p>VirusTotal has no result for this file, or no key is set on the server.</p>}</Section>
      {file && <Section title="The file"><FileDetails file={file} analysed={data.created_at} /></Section>}
      <Section title="Report"><ReportForm analysisId={data.analysis_id} /></Section>
    </article>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="section">
      <h2>{title}</h2>
      <div>{children}</div>
    </section>
  )
}

function Findings({ ai, id }: { ai: GroqAnalysis; id: string }) {
  return (
    <>
      <p className="lead">{ai.behavior_summary}</p>
      <p className="quiet">The AI is {ai.confidence}% confident that this is {ai.malware_family}.{ai.analyst_notes && ` Its note: ${ai.analyst_notes}`}</p>
      {ai.recommended_actions.length > 0 && (
        <Section title="What to do">
          <ul className="plain-list">{ai.recommended_actions.map((action) => <li key={action}>{action}</li>)}</ul>
        </Section>
      )}
      {ai.mitre_techniques.length > 0 && (
        <Section title="How it attacks">
          <ol className="tactics">
            {byTactic(ai.mitre_techniques).map(([tactic, techniques]) => (
              <li key={tactic}>
                <h3>{tactic}</h3>
                {techniques.map((technique) => (
                  <p key={technique.technique_id}>
                    <a href={`https://attack.mitre.org/techniques/${technique.technique_id.replace('.', '/')}/`}>{technique.technique_name}</a>{' '}
                    {technique.description} <span className="quiet">{technique.confidence}% confident</span>
                  </p>
                ))}
              </li>
            ))}
          </ol>
        </Section>
      )}
      <Section title="Indicators"><Indicators iocs={ai.iocs} analysisId={id} family={ai.malware_family} /></Section>
    </>
  )
}

function Engines({ vt }: { vt: VirusTotalResult }) {
  return (
    <>
      <p className="lead">{vt.detections} of {vt.total_engines} engines flag it</p>
      <meter min={0} max={vt.total_engines || 1} value={vt.detections} aria-label="Engines that flag it" />
      <p>First seen {dateTime(vt.first_seen)}. Last checked {dateTime(vt.last_seen)}.</p>
      {vt.engine_hits.length > 0 && (
        <details>
          <summary>Engines that flag it</summary>
          <ul className="columns">{vt.engine_hits.map((hit) => <li key={hit.engine}>{hit.engine}: {hit.result}</li>)}</ul>
        </details>
      )}
      <p><a href={vt.vt_link}>Open on VirusTotal</a></p>
    </>
  )
}

function FileDetails({ file, analysed }: { file: StaticAnalysis; analysed: string }) {
  return (
    <>
      <dl className="facts">
        <div><dt>Type</dt><dd>{file.file_type}</dd></div>
        <div><dt>Size</dt><dd>{fileSize(file.file_size)}</dd></div>
        <div><dt>Packed</dt><dd>{file.is_packed ? 'Yes, its real code is hidden' : 'No'}</dd></div>
        {file.compile_timestamp && <div><dt>Compiled</dt><dd>{dateTime(file.compile_timestamp)}</dd></div>}
        {file.entry_point && <div><dt>Entry point</dt><dd><code>{file.entry_point}</code></dd></div>}
        <div><dt>Analysed</dt><dd>{dateTime(analysed)}</dd></div>
        <div><dt>MD5</dt><dd><code>{file.md5}</code></dd></div>
        <div><dt>SHA-1</dt><dd><code>{file.sha1}</code></dd></div>
        <div><dt>SHA-256</dt><dd><code>{file.sha256}</code></dd></div>
      </dl>
      {file.yara_hits.length > 0 && (
        <details open>
          <summary>YARA rules it matches ({file.yara_hits.length})</summary>
          <ul className="plain-list">{file.yara_hits.map((hit) => <li key={hit.rule_name}><strong>{hit.rule_name}</strong> {hit.description}</li>)}</ul>
        </details>
      )}
      {file.pe_sections.length > 0 && (
        <details>
          <summary>Sections ({file.pe_sections.length})</summary>
          <div className="scroll">
            <table>
              <thead><tr><th>Name</th><th>Entropy, out of 8</th><th>Size on disk</th><th>Size in memory</th></tr></thead>
              <tbody>
                {file.pe_sections.map((section) => (
                  <tr key={section.name + section.md5} className={section.suspicious ? 'suspicious' : undefined}>
                    <td><code>{section.name}</code></td>
                    <td><meter min={0} max={8} value={section.entropy} aria-hidden="true" /> {section.entropy.toFixed(1)}{section.suspicious && ', suspicious'}</td>
                    <td>{fileSize(section.raw_size)}</td>
                    <td>{fileSize(section.virtual_size)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
      {file.imports.length > 0 && (
        <details>
          <summary>Imported functions ({file.imports.length}, {file.imports.filter((item) => item.suspicious).length} suspicious)</summary>
          <ul className="columns">
            {[...file.imports].sort((a, b) => Number(b.suspicious) - Number(a.suspicious)).map((item) => (
              <li key={`${item.dll} ${item.function}`} className={item.suspicious ? 'suspicious' : undefined}><code>{item.function}</code> {item.dll}</li>
            ))}
          </ul>
        </details>
      )}
      {file.strings_extracted.length > 0 && (
        <details>
          <summary>Text in the file ({file.strings_extracted.length})</summary>
          <pre>{file.strings_extracted.join('\n')}</pre>
        </details>
      )}
    </>
  )
}
