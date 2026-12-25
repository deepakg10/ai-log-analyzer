export type Severity = 'critical' | 'high' | 'medium' | 'low'

export interface Issue {
  id: string
  title: string
  category: string
  severity: Severity
  count: number
  first_seen: string | null
  last_seen: string | null
  samples: { line: number; text: string }[]
  steps: string[]
}

export interface Bucket {
  start: string
  total: number
  errors: number
  warnings: number
}

export interface Report {
  lines: number
  entries: number
  truncated: boolean
  levels: Record<string, number>
  issue_count: number
  issues: Issue[]
  anomalies: { kind: string; severity: Severity; title: string; at: string | null; detail: string }[]
  timeline: Bucket[]
  bucket_seconds: number
  ai: { status: 'ok' | 'off' | 'error'; text: string } | null
}

export interface Health {
  ai_enabled: boolean
  max_upload_mb: number
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(path, init)
  } catch {
    throw new Error('Could not reach the server. Check that the backend is running.')
  }
  const body = await response.json().catch(() => null)
  if (!response.ok) {
    const detail = body?.detail
    throw new Error(typeof detail === 'string' ? detail : `The server returned an error (${response.status}).`)
  }
  return body as T
}

export const getHealth = () => request<Health>('/api/health')

export function analyzeLog(file: File, useAi: boolean) {
  const form = new FormData()
  form.append('file', file)
  form.append('use_ai', String(useAi))
  return request<Report>('/api/analyze', { method: 'POST', body: form })
}
