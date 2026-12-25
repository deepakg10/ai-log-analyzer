import { useState } from 'react'
import type { Bucket } from './api'
import { formatDuration, formatTime, niceMax } from './format'

const WIDTH = 960
const HEIGHT = 200
const LEFT = 44
const BASE = 172
const TOP = 10

/** A column with rounded top corners and a square base. */
function column(x: number, y: number, w: number, h: number, round: boolean) {
  const r = round ? Math.min(4, w / 2, h) : 0
  return `M${x} ${y + h}V${y + r}q0 ${-r} ${r} ${-r}h${w - 2 * r}q${r} 0 ${r} ${r}V${y + h}z`
}

export function Timeline({ buckets, seconds }: { buckets: Bucket[]; seconds: number }) {
  const [active, setActive] = useState<number | null>(null)
  const max = niceMax(Math.max(...buckets.map((b) => b.errors + b.warnings)))
  const band = (WIDTH - LEFT) / buckets.length
  const width = Math.min(24, Math.max(2, band - 2))
  const scale = (n: number) => (n / max) * (BASE - TOP)
  const shown = active === null ? null : buckets[active]
  const labels = [...new Set([0, Math.floor((buckets.length - 1) / 2), buckets.length - 1])]

  return (
    <section className="timeline">
      <div className="section-head">
        <h2>Errors and warnings over time</h2>
        <p className="legend">
          <span className="key key-error" /> Errors <span className="key key-warning" /> Warnings
        </p>
      </div>
      <div className="plot" onMouseLeave={() => setActive(null)}>
        <svg
          viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
          role="img"
          aria-label={`Errors and warnings per ${formatDuration(seconds)}. The table below has the same numbers.`}
        >
          {[0, max / 2, max].map((tick) => (
            <g key={tick}>
              <line className={tick ? 'grid' : 'axis'} x1={LEFT} x2={WIDTH} y1={BASE - scale(tick)} y2={BASE - scale(tick)} />
              <text x={LEFT - 8} y={BASE - scale(tick) + 4} textAnchor="end">{tick.toLocaleString('en')}</text>
            </g>
          ))}
          {buckets.map((b, i) => {
            const x = LEFT + i * band + (band - width) / 2
            const errors = scale(b.errors)
            const warnings = scale(b.warnings)
            const gap = errors && warnings ? 2 : 0
            return (
              <g key={b.start} opacity={active === null || active === i ? 1 : 0.45}>
                {errors > 0 && <path className="mark-error" d={column(x, BASE - errors, width, errors, !warnings)} />}
                {warnings > gap && (
                  <path className="mark-warning" d={column(x, BASE - errors - warnings, width, warnings - gap, true)} />
                )}
                <rect x={LEFT + i * band} y={0} width={band} height={BASE} fill="transparent" onMouseEnter={() => setActive(i)} />
              </g>
            )
          })}
          {labels.map((i, n) => (
            <text
              key={i}
              x={n === 0 ? LEFT : n === labels.length - 1 ? WIDTH : LEFT + (i + 0.5) * band}
              y={HEIGHT - 8}
              textAnchor={n === 0 ? 'start' : n === labels.length - 1 ? 'end' : 'middle'}
            >
              {formatTime(buckets[i]!.start)}
            </text>
          ))}
        </svg>
        {shown && active !== null && (
          <div className="tooltip" style={{ left: `clamp(80px, ${((LEFT + (active + 0.5) * band) / WIDTH) * 100}%, calc(100% - 80px))` }}>
            <strong>{formatTime(shown.start)}</strong>
            <span>{shown.errors} errors</span>
            <span>{shown.warnings} warnings</span>
            <span>{shown.total} entries</span>
          </div>
        )}
      </div>
      <details>
        <summary>Show as a table</summary>
        <div className="table-scroll">
          <table>
            <thead>
              <tr><th>Start (UTC)</th><th>Errors</th><th>Warnings</th><th>All entries</th></tr>
            </thead>
            <tbody>
              {buckets.filter((b) => b.total > 0).map((b) => (
                <tr key={b.start}><td>{formatTime(b.start)}</td><td>{b.errors}</td><td>{b.warnings}</td><td>{b.total}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </section>
  )
}
