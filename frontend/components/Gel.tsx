import { bands } from '@/lib/samples'

/** A file's fingerprint: its hash as bands on a stained strip. */
export default function Gel({ hash, large = false }: { hash: string; large?: boolean }) {
  return (
    <svg className={large ? 'gel large' : 'gel'} viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true">
      {bands(hash).map((band) => (
        <rect key={band.x} x={band.x} width={band.width} height="10" opacity={0.08 + band.strength * 0.92} />
      ))}
    </svg>
  )
}
