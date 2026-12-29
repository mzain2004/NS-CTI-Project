export interface BlockRequest {
  ip: string
  reason: string
  analysis_id: string | null
}

export interface BlockResponse {
  status: string
  ip: string
  reason: string
  analysis_id: string | null
}
