import type { AnalysisResult, MitreTechnique, RiskLevel } from '@shared/types'
import { MITRE_TACTICS } from '@ns-cti/shared/constants'

export const RISKS: RiskLevel[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
export const RISK_NAMES: Record<RiskLevel, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }

// The server sends these made-up records until there are real ones (backend/services/sample_data.py)
const EXAMPLE_ANALYSES = [
  'a3f1e2d4b5c6789012345678901234567890abcdef1234567890abcdef123456',
  'b4c2f3e5a6d7890123456789012345678901bcdef2345678901bcdef234567',
  'c5d3g4f6b7e8901234567890123456789012cdef3456789012cdef3456789',
]
export const isExample = (id: string) => id.startsWith('seed-') || EXAMPLE_ANALYSES.includes(id)

export const riskOf = (analysis: AnalysisResult) => analysis.groq_analysis?.risk_level ?? null

/** Techniques under the stage of an attack they belong to, in the order an attack goes. */
export function byTactic(techniques: MitreTechnique[]): [string, MitreTechnique[]][] {
  const groups = new Map<string, MitreTechnique[]>()
  for (const technique of techniques) {
    groups.set(technique.tactic, [...(groups.get(technique.tactic) ?? []), technique])
  }
  const place = (tactic: string) => {
    const index = (MITRE_TACTICS as readonly string[]).indexOf(tactic)
    return index === -1 ? MITRE_TACTICS.length : index
  }
  return [...groups].sort(([a], [b]) => place(a) - place(b))
}

export interface Band {
  x: number
  width: number
  strength: number
}

/**
 * Turns a hash into bands on a strip, like proteins on a stained gel. Each byte is one band:
 * its first digit sets the width, its second how dark it is. The same file always gives the same strip.
 */
export function bands(hash: string): Band[] {
  const digits = [...hash].map((digit) => Number.parseInt(digit, 36) % 16)
  const raw: Band[] = []
  let x = 0
  for (let i = 0; i + 1 < digits.length; i += 2) {
    const width = 1 + digits[i] / 5
    raw.push({ x, width, strength: digits[i + 1] / 15 })
    x += width + 0.9
  }
  return raw.map((band) => ({ x: (band.x / x) * 100, width: (band.width / x) * 100, strength: band.strength }))
}
