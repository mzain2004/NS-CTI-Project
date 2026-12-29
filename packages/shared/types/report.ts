import type { RiskLevel } from './analysis'

export interface ReportLinks {
  report_id: string
  pdf_url: string | null // null when the server can't make PDFs
  json_url: string
  ioc_url: string
}

export interface Report extends ReportLinks {
  analysis_id: string | null
  file_name: string | null
  risk_level: RiskLevel | null
  generated_at: string
}
