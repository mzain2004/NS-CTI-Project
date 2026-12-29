'use client'

import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { useState } from 'react'
import { getHealth } from '@/lib/api'
import { useApi } from '@/lib/useApi'

const PAGES = [
  ['/', 'Files'],
  ['/cowrie', 'Honeypot'],
  ['/wazuh', 'Alerts'],
  ['/pfsense', 'Firewall'],
  ['/reports', 'Reports'],
]

const SERVICES = [
  ['groq', 'Groq, for AI analysis'],
  ['virustotal', 'VirusTotal'],
  ['cowrie', 'Cowrie honeypot'],
  ['wazuh', 'Wazuh'],
] as const

export default function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname()
  const [open, setOpen] = useState(false)
  const health = useApi(getHealth)
  const isHere = (href: string) => (href === '/' ? path === '/' || path.startsWith('/analysis') : path === href)

  return (
    <div className="shell">
      <a className="skip" href="#main">Skip to content</a>
      <header className="side">
        <Link className="logo" href="/">AutoShield</Link>
        <button type="button" className="menu-button" aria-expanded={open} aria-controls="menu" onClick={() => setOpen(!open)}>
          Menu
        </button>
        <div id="menu" className={open ? 'menu open' : 'menu'}>
          <nav aria-label="Main">
            {PAGES.map(([href, name]) => (
              <Link key={href} href={href} aria-current={isHere(href) ? 'page' : undefined} onClick={() => setOpen(false)}>
                {name}
              </Link>
            ))}
          </nav>
          <section className="services">
            <h2>Connections</h2>
            {health.error ? (
              <p>{health.error}</p>
            ) : (
              <ul>
                {SERVICES.map(([key, name]) => {
                  const on = health.data?.services[key]
                  return (
                    <li key={key} data-on={on}>
                      {name}
                      <span>{on === undefined ? 'checking' : on ? 'on' : 'off'}</span>
                    </li>
                  )
                })}
              </ul>
            )}
          </section>
        </div>
      </header>
      <main id="main">{children}</main>
    </div>
  )
}
