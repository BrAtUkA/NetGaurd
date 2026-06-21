import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../../lib/api'
import { fmtNum } from '../../lib/format'
import { useStore } from '../../lib/store'

export default function TopSourceIPsBar({ windowSeconds = 3600, limit = 8 }) {
  const [rows, setRows] = useState(null)
  const [error, setError] = useState(null)
  const refreshMs = useStore((s) => s.kpiRefreshMs)

  useEffect(() => {
    let alive = true
    async function tick() {
      try {
        const r = await api.agg.topSourceIps(windowSeconds, limit)
        if (!alive) return
        setRows(r.rows || [])
        setError(null)
      } catch (e) { if (alive) setError(String(e.message || e)) }
    }
    tick()
    const id = setInterval(tick, Math.max(2000, refreshMs))
    return () => { alive = false; clearInterval(id) }
  }, [windowSeconds, limit, refreshMs])

  const max = Math.max(1, ...(rows || []).map((r) => r.count || 0))

  return (
    <div className="card">
      <div className="card-hd">
        <span className="card-hd-title">Top source IPs</span>
        <span className="card-hd-meta">last {Math.floor(windowSeconds / 60)}m</span>
      </div>
      <div className="px-5 py-4 flex flex-col gap-3">
        {rows === null && (
          <div className="text-[12px] py-6 text-center" style={{ color: 'var(--color-text-faint)' }}>Loading…</div>
        )}
        {error && (
          <div className="text-[12px] py-6 text-center" style={{ color: 'var(--color-crit-ink)' }}>{error}</div>
        )}
        {rows && rows.length === 0 && (
          <div className="text-[12px] py-6 text-center" style={{ color: 'var(--color-text-faint)' }}>
            no attack source IPs in window
          </div>
        )}
        {rows && rows.map((r) => {
          const pct = (r.count / max) * 100
          const cats = (r.categories || []).slice(0, 2).join(' · ')
          return (
            <Link
              key={r.src_ip}
              to={`/forensics/${r.src_ip}`}
              style={{ textDecoration: 'none', display: 'block' }}
              className="group"
            >
              <div className="flex items-baseline gap-2 mb-1">
                <span
                  className="mono text-[12.5px]"
                  style={{ color: 'var(--color-text)' }}
                >
                  {r.src_ip}
                </span>
                {cats && (
                  <span className="text-[11px]" style={{ color: 'var(--color-text-faint)' }}>
                    {cats}
                  </span>
                )}
                <span
                  className="mono kpi-value ml-auto"
                  style={{ fontSize: 12.5 }}
                >
                  {fmtNum(r.count)}
                </span>
              </div>
              <div
                style={{
                  height: 6,
                  background: 'var(--color-card-2)',
                  borderRadius: 999,
                  overflow: 'hidden',
                }}
              >
                <div
                  style={{
                    height: '100%',
                    width: `${pct}%`,
                    background: 'linear-gradient(90deg, var(--color-accent), var(--color-accent-bright))',
                    borderRadius: 999,
                    transition: 'width 400ms ease',
                  }}
                />
              </div>
            </Link>
          )
        })}
      </div>
    </div>
  )
}
