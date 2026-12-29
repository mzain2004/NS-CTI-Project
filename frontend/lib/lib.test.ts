import { describe, expect, it } from 'vitest'
import { explain } from './api'
import { dateTime, duration, fileSize } from './format'
import { bands, byTactic, isExample } from './samples'

const technique = (tactic: string) => ({ technique_id: '', technique_name: '', tactic, description: '', confidence: 1 })

describe('explain', () => {
  it('reads every shape the server uses', () => {
    expect(explain({ detail: 'Sample not found' }, 404)).toBe('Sample not found')
    expect(explain({ detail: { status: 'not_configured', message: 'No login' } }, 503)).toBe('No login')
    expect(explain({ detail: [{ msg: 'Value error, not an address' }] }, 422)).toBe('not an address')
  })
  it('has words for an answer without an explanation', () => {
    expect(explain(null, 502)).toBe('The analysis server is not answering.')
    expect(explain('oops', 500)).toBe('The server answered with an error (500).')
  })
})

describe('bands', () => {
  it('gives one hash one strip, inside its edges', () => {
    const strip = bands('0f'.repeat(32))
    expect(strip).toHaveLength(32)
    expect(strip).toEqual(bands('0f'.repeat(32)))
    expect(strip.at(-1)!.x + strip.at(-1)!.width).toBeLessThanOrEqual(100)
    expect(strip).not.toEqual(bands('1f'.repeat(32)))
  })
})

describe('byTactic', () => {
  it('follows the order of an attack and keeps unknown tactics', () => {
    const order = byTactic([technique('Impact'), technique('Odd'), technique('Execution'), technique('Impact')])
    expect(order.map(([tactic, list]) => [tactic, list.length])).toEqual([['Execution', 1], ['Impact', 2], ['Odd', 1]])
  })
})

describe('format', () => {
  it('writes sizes, times and durations', () => {
    expect(fileSize(512)).toBe('512 bytes')
    expect(fileSize(2048576)).toBe('2.0 MB')
    expect(dateTime('1717200000')).toContain('2024')
    expect(dateTime(null)).toBe('Unknown')
    expect(duration(150)).toBe('2 min 30 s')
  })
})

describe('isExample', () => {
  it('knows the made-up records', () => {
    expect(isExample('seed-wazuh-1')).toBe(true)
    expect(isExample('0'.repeat(64))).toBe(false)
  })
})
