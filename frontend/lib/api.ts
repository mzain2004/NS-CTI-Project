import type {
  AnalysisResult,
  BlockRequest,
  BlockResponse,
  CowrieSample,
  CowrieSession,
  Report,
  ReportLinks,
  WazuhAlert,
} from '@shared/types'

export interface Health {
  services: Record<'groq' | 'virustotal' | 'wazuh' | 'cowrie' | 'pfsense', boolean>
}

/** The server's own explanation, which FastAPI puts in `detail` in one of three shapes. */
export function explain(body: unknown, status: number): string {
  const detail = (body as { detail?: unknown } | null)?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail) && detail[0]?.msg) return String(detail[0].msg).replace(/^Value error, /, '')
  const message = (detail as { message?: unknown } | undefined)?.message
  if (typeof message === 'string') return message
  return status >= 502 ? 'The analysis server is not answering.' : `The server answered with an error (${status}).`
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api${path}`, { cache: 'no-store', ...init })
  } catch {
    throw new Error('The analysis server could not be reached.')
  }
  const body = await response.json().catch(() => null)
  if (!response.ok) throw new Error(explain(body, response.status))
  return body as T
}

const post = (body: unknown): RequestInit => ({
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
})

export const listAnalyses = () => request<AnalysisResult[]>('/analyze/list')
export const getAnalysis = (id: string) => request<AnalysisResult>(`/analyze/${encodeURIComponent(id)}`)
export const getHealth = () => request<Health>('/health')
export const listSessions = () => request<CowrieSession[]>('/cowrie/logs')
export const listCaught = () => request<CowrieSample[]>('/cowrie/samples')
export const listAlerts = () => request<WazuhAlert[]>('/wazuh/alerts')
export const listReports = () => request<Report[]>('/report/list')

export function analyzeFile(file: File) {
  const body = new FormData()
  body.append('file', file)
  return request<AnalysisResult>('/analyze', { method: 'POST', body })
}

export const analyzeCaught = (sample: CowrieSample) =>
  request<AnalysisResult>(`/analyze?${new URLSearchParams({ cowrie_sample: sample.full_path })}`, { method: 'POST' })

export const blockAddress = (block: BlockRequest) => request<BlockResponse>('/pfsense/block', post(block))

export const makeReport = (analysisId: string, analyst: string) =>
  request<ReportLinks>('/report/generate', post({ analysis_id: analysisId, analyst, formats: ['pdf', 'json', 'ioc_txt'] }))

export const deleteReport = (id: string) => request<unknown>(`/report/${id}`, { method: 'DELETE' })
