import { useEffect, useState, useMemo } from 'react'
import { ArrowUp } from 'lucide-react'
import { api } from '../../lib/api'
import { fmtNum } from '../../lib/format'
import { useStore } from '../../lib/store'

export default function AlertRateChart({ windowSeconds = 3600, bucketSeconds = 60 }) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const refreshMs = useStore((s) => s.kpiRefreshMs)

  useEffect(() => {
    let alive = true
    async function tick() {
      try {
        const r = await api.agg.alertRate(windowSeconds, bucketSeconds)
        if (!alive) return
        const shaped = (r.rows || []).map((row) => ({
          t: new Date(row.bucket_start).getTime(),
          alerts: row.alert_count || 0,
          critical: row.critical_count || 0,
          high: row.high_count || 0,
        }))
        setData(shaped)
        setError(null)
      } catch (e) { if (alive) setError(String(e.message || e)) }
    }
    tick()
    const id = setInterval(tick, Math.max(2000, refreshMs))
    return () => { alive = false; clearInterval(id) }
  }, [windowSeconds, bucketSeconds, refreshMs])

  const stats = useMemo(() => {
    if (!data || data.length === 0) return { total: 0, max: 1, trend: null }
    const total = data.reduce((s, r) => s + r.alerts, 0)
    const max = Math.max(1, ...data.map((r) => r.alerts))
    const half = Math.floor(data.length / 2)
    const left = data.slice(0, half).reduce((s, r) => s + r.alerts, 0)
    const right = data.slice(half).reduce((s, r) => s + r.alerts, 0)
    const trend = left > 0 ? ((right - left) / left) * 100 : null
    return { total, max, trend }
  }, [data])

  const isEmpty = data && data.length === 0

  return (
    <div className="card">
      <div className="card-hd">
        <span className="card-hd-title">Alert rate</span>
        <span className="card-hd-meta">last {Math.floor(windowSeconds / 60)} min</span>
      </div>
      <div className="px-5 pt-4 pb-4">
        {isEmpty || data === null ? (
          <div
            className="flex items-center justify-center text-[12px]"
            style={{ height: 140, color: 'var(--color-text-faint)' }}
          >
            {data === null ? 'Loading…' : error || 'no alerts in window'}
          </div>
        ) : (
          <>
            <div className="flex items-baseline gap-3 mb-4">
              <span className="kpi-value" style={{ fontSize: 32 }}>{fmtNum(stats.total)}</span>
              <span className="text-[12px]" style={{ color: 'var(--color-text-faint)' }}>
                alerts in window
              </span>
              {stats.trend != null && Math.abs(stats.trend) >= 1 && (
                <span
                  className="ml-auto inline-flex items-center gap-1 text-[12px]"
                  style={{ color: stats.trend > 0 ? 'var(--color-crit-ink)' : 'var(--color-low-ink)' }}
                >
                  <ArrowUp size={11} strokeWidth={2} style={{ transform: stats.trend > 0 ? 'none' : 'rotate(180deg)' }} />
                  {Math.abs(stats.trend).toFixed(0)}% vs prior bucket
                </span>
              )}
            </div>

            <svg width="100%" height={120} viewBox="0 0 600 120" preserveAspectRatio="none" style={{ display: 'block' }}>
              {[0.25, 0.5, 0.75].map((p) => (
                <line key={p} x1="0" x2="600" y1={120 * p} y2={120 * p}
                  stroke="var(--color-divider)" strokeDasharray="2 4" />
              ))}
              {data.map((row, i) => {
                const w = 600 / data.length
                const h = (row.alerts / stats.max) * 100
                const hc = (row.critical / stats.max) * 100
                return (
                  <g key={i}>
                    <rect
                      x={i * w + 2}
                      y={120 - h - 2}
                      width={Math.max(1, w - 4)}
                      height={h}
                      fill="var(--color-accent)"
                      opacity={0.85}
                      rx={3}
                    />
                    {hc > 0 && (
                      <rect
                        x={i * w + 2}
                        y={120 - hc - 2}
                        width={Math.max(1, w - 4)}
                        height={hc}
                        fill="var(--color-crit-dot)"
                        opacity={0.9}
                        rx={3}
                      />
                    )}
                  </g>
                )
              })}
            </svg>
          </>
        )}
      </div>
    </div>
  )
}
