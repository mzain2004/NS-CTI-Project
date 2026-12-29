import type { RiskLevel } from '@shared/types'
import type { Loaded } from '@/lib/useApi'
import { RISK_NAMES } from '@/lib/samples'

export function Risk({ level }: { level: RiskLevel | null }) {
  return <span className={`risk ${level?.toLowerCase() ?? 'none'}`}>{level ? `${RISK_NAMES[level]} risk` : 'Not rated'}</span>
}

export function ExampleNotice({ what }: { what: string }) {
  return <p className="notice">These {what} are made-up examples. Real ones will replace them.</p>
}

/** Shows the wait, the failure or the result of useApi. */
export function Result<T>({ from, children }: { from: Loaded<T>; children: (data: T) => React.ReactNode }) {
  if (from.data) return <>{children(from.data)}</>
  if (!from.error) return <p className="quiet" role="status">Loading</p>
  return (
    <div className="problem" role="alert">
      <p>{from.error}</p>
      <button type="button" className="button" onClick={from.reload}>Try again</button>
    </div>
  )
}
