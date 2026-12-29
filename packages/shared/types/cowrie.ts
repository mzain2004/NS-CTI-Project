export interface CowrieSession {
  session_id: string
  timestamp: string
  src_ip: string
  src_port: number
  dst_port: number
  protocol: string
  username: string | null
  password: string | null
  commands: string[]
  duration_seconds: number
  files_downloaded: string[]
  country: string | null
}

export interface CowrieSample {
  sha256: string
  filename: string
  size: number
  modified_at: string
  full_path: string
}
