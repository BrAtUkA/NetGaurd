import { useEffect, useMemo, useState } from 'react'
import { api } from '../../lib/api'
import { categoryColor, categorySortKey, fmtNum } from '../../lib/format'
import { useStore } from '../../lib/store'

export default function CategoryDonut({ windowSeconds = 3600 }) {
  const [raw, setRaw] = useState(null)
  const [error, setError] = useState(null)
  const refreshMs = useStore((s) => s.kpiRefreshMs)

  useEffect(() => {
    let alive = true
    async function tick() {
      try {
        const r = await api.agg.categoryDistribution(windowSeconds)
        if (!alive) return
        setRaw(r.rows || [])
        setError(null)
      } catch (e) { if (alive) setError(String(e.message || e)) }
    }
    tick()
    const id = setInterval(tick, Math.max(2000, refreshMs))
    return () => { alive = false; clearInterval(id) }
  }, [windowSeconds, refreshMs])

  const { data, total } = useMemo(() => {
    const filtered = (raw || [])
      .filter((r) => r.category !== 'BENIGN')
      .slice()
      .sort((a, b) => categorySortKey(a.category) - categorySortKey(b.category))
    const total = filtered.reduce((s, r) => s + (r.count || 0), 0)
    return { data: filtered, total }
  }, [raw])

  return (
    <div className="card">
      <div className="card-hd">
        <span className="card-hd-title">Categories</span>
        <span className="card-hd-meta">last {Math.floor(windowSeconds / 60)}m</span>
      </div>
      <div className="px-5 py-5">
        {raw === null ? (
          <div className="flex items-center justify-center text-[12px]"
            style={{ height: 160, color: 'var(--color-text-faint)' }}>Loading…</div>
        ) : error ? (
          <div className="flex items-center justify-center text-[12px]"
            style={{ height: 160, color: 'var(--color-crit-ink)' }}>{error}</div>
        ) : data.length === 0 ? (
          <div className="flex items-center justify-center text-[12px]"
            style={{ height: 160, color: 'var(--color-text-faint)' }}>
            no attack alerts in window
          </div>
        ) : (
          <div className="grid items-center gap-4" style={{ gridTemplateColumns: '160px 1fr' }}>
            <Donut data={data} total={total} />
            <ul className="flex flex-col gap-2 m-0 p-0" style={{ listStyle: 'none' }}>
              {data.slice()
                .sort((a, b) => (b.count || 0) - (a.count || 0))
                .map((r) => (
                  <li key={r.category} className="flex items-center gap-2 text-[12px]">
                    <span
                      className="shrink-0 rounded-sm"
                      style={{ width: 8, height: 8, background: categoryColor(r.category) }}
                    />
                    <span className="flex-1 truncate" style={{ color: 'var(--color-text-muted)' }}>
                      {r.category}
                    </span>
                    <span className="mono" style={{ color: 'var(--color-text)' }}>
                      {fmtNum(r.count)}
                    </span>
                    {total > 0 && (
                      <span
                        className="mono w-9 text-right text-[11px]"
                        style={{ color: 'var(--color-text-faint)' }}
                      >
                        {((r.count / total) * 100).toFixed(0)}%
                      </span>
                    )}
                  </li>
                ))}
            </ul>
          </div>
        )}
      </div>
    </div>
  )
}

function Donut({ data, total }) {
  const r = 56, cx = 80, cy = 80
  let acc = 0
  return (
    <svg width="160" height="160" viewBox="0 0 160 160">
      {data.map((c) => {
        const frac = (c.count || 0) / Math.max(1, total)
        const start = acc * 2 * Math.PI - Math.PI / 2
        acc += frac
        const end = acc * 2 * Math.PI - Math.PI / 2
        const large = frac > 0.5 ? 1 : 0
        const x1 = cx + r * Math.cos(start), y1 = cy + r * Math.sin(start)
        const x2 = cx + r * Math.cos(end),   y2 = cy + r * Math.sin(end)
        return (
          <path
            key={c.category}
            d={`M ${cx} ${cy} L ${x1} ${y1} A ${r} ${r} 0 ${large} 1 ${x2} ${y2} Z`}
            fill={categoryColor(c.category)}
            opacity={0.92}
            stroke="var(--color-card)"
            strokeWidth={3}
          />
        )
      })}
      <circle cx={cx} cy={cy} r={32} fill="var(--color-card)" />
      <text
        x={cx}
        y={cy - 2}
        textAnchor="middle"
        style={{ fontSize: 22, fontWeight: 600, fill: 'var(--color-text)', letterSpacing: '-0.02em' }}
      >
        {fmtNum(total)}
      </text>
      <text
        x={cx}
        y={cy + 14}
        textAnchor="middle"
        style={{ fontSize: 10.5, fill: 'var(--color-text-faint)' }}
      >
        alerts
      </text>
    </svg>
  )
}
