import type { Metadata } from 'next'
import localFont from 'next/font/local'
import Shell from '@/components/Shell'
import './globals.css'

const instrument = localFont({ src: './fonts/instrument-sans.woff2', weight: '400 700', display: 'swap' })

export const metadata: Metadata = {
  title: { default: 'AutoShield', template: '%s | AutoShield' },
  description: 'Analyse suspicious files, and see what the honeypot and the servers report.',
}

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={instrument.className}>
      <body>
        <Shell>{children}</Shell>
      </body>
    </html>
  )
}
