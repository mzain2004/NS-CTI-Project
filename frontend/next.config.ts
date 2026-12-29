import type { NextConfig } from 'next'

const nextConfig: NextConfig = {
  output: 'standalone',
  // nginx sends /api to the backend in production. In development, Next.js does.
  async rewrites() {
    if (process.env.NODE_ENV === 'production') return []
    return [{ source: '/api/:path*', destination: `${process.env.BACKEND_URL ?? 'http://localhost:8000'}/api/:path*` }]
  },
}

export default nextConfig
