'use client'

import { useState } from 'react'
import type { WazuhSeverity } from '@shared/types'
import { Result } from '@/components/bits'
import BlockButton from '@/components/BlockButton'
import { listAlerts } from '@/lib/api'
import { dateTime } from '@/lib/format'
import { isExample } from '@/lib/samples'
import { useApi } from '@/lib/useApi'

const LEVELS: WazuhSeverity[] = ['critical', 'high', 'medium', 'low']

export default function AlertsPage() {
  const alerts = useApi(listAlerts)
  const [level, setLevel] = useState<WazuhSeverity | 'all'>('all')
  return (
    <>
      <h1>Alerts</h1>
      <p className="lead">What Wazuh noticed on your servers.</p>
      <Result from={alerts}>
        {(list) => {
          const count = (name: WazuhSeverity) => list.filter((alert) => alert.severity === name).length
          const shown = list.filter((alert) => level === 'all' || alert.severity === level)
          return (
            <>
              {list.some((alert) => isExample(alert.alert_id)) && <p className="notice">These alerts are made-up examples. The server does not read real ones from Wazuh yet.</p>}
              <div className="filter" role="group" aria-label="Severity">
                <button type="button" aria-pressed={level === 'all'} onClick={() => setLevel('all')}>All {list.length}</button>
                {LEVELS.filter(count).map((name) => (
                  <button type="button" key={name} aria-pressed={level === name} onClick={() => setLevel(name)}>
                    {name[0].toUpperCase() + name.slice(1)} {count(name)}
                  </button>
                ))}
              </div>
              {!list.length && <p>There are no alerts.</p>}
              <ul className="alerts">
                {shown.map((alert) => (
                  <li key={alert.alert_id}>
                    <span className={`risk ${alert.severity}`}>{alert.severity[0].toUpperCase() + alert.severity.slice(1)}</span>
                    <div>
                      <h2>{alert.rule_description}</h2>
                      <p>{alert.agent_name}, {dateTime(alert.timestamp)}{alert.mitre_tactic && `. ${alert.mitre_tactic}`}</p>
                      <details><summary>Log line</summary><pre>{alert.full_log}</pre></details>
                    </div>
                    {alert.src_ip && <div className="source"><code>{alert.src_ip}</code> <BlockButton ip={alert.src_ip} reason={alert.rule_description} /></div>}
                  </li>
                ))}
              </ul>
            </>
          )
        }}
      </Result>
    </>
  )
}
