import { useEffect, useState } from 'react'
import { Activity, Network, ShieldAlert, Gauge, ArrowUp } from 'lucide-react'
import { api } from '../../lib/api'
import { fmtCompact, fmtMbps, fmtNum } from '../../lib/format'
import { useStore } from '../../lib/store'

function Spark({ data, width = 92, height = 32, color }) {
  if (!data || data.length < 2) {
    return <div style={{ width, height }} />
  }
  const min = Math.min(...data)
  const max = Math.max(...data)
  const range = (max - min) || 1
  const pts = data.map((v, i) => [
    (i / (data.length - 1)) * width,
    height - ((v - min) / range) * (height - 4) - 2,
  ])
  const path = pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ')
  const area = `${path} L${width},${height} L0,${height} Z`
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} style={{ display: 'block' }}>
      <path d={area} fill={color || 'var(--color-accent)'} opacity={0.12} />
      <path d={path} stroke={color || 'var(--color-accent)'} strokeWidth={1.6} fill="none" strokeLinecap="round" />
    </svg>
  )
}

function TrendBadge({ value }) {
  if (value == null || !Number.isFinite(value) || Math.abs(value) < 0.5) return null
  const positive = value > 0
  return (
    <span
      className="inline-flex items-center gap-[2px] text-[11.5px]"
      style={{ color: positive ? 'var(--color-crit-ink)' : 'var(--color-low-ink)' }}
    >
      <ArrowUp size={11} strokeWidth={2} style={{ transform: positive ? 'none' : 'rotate(180deg)' }} />
      {Math.abs(value).toFixed(0)}%
    </span>
  )
}

function Kpi({ icon: Icon, label, value, sub, trend, accent, spark, sparkColor }) {
  return (
    <div className="card" style={{ padding: 18, display: 'flex', flexDirection: 'column', gap: 12, minHeight: 112 }}>
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span
            className="w-7 h-7 rounded-lg inline-flex items-center justify-center"
            style={{
              background: accent || 'var(--color-card-2)',
              color: accent ? 'white' : 'var(--color-text-muted)',
            }}
          >
            <Icon size={15} strokeWidth={1.7} />
          </span>
          <span className="eyebrow" style={{ fontSize: 12 }}>{label}</span>
        </div>
        <TrendBadge value={trend} />
      </div>
      <div className="flex items-end justify-between gap-2">
        <div>
          <div className="kpi-value" style={{ fontSize: 28, lineHeight: 1 }}>{value}</div>
          {sub && (
            <div className="text-[11.5px] mt-1" style={{ color: 'var(--color-text-faint)' }}>
              {sub}
            </div>
          )}
        </div>
        {spark && <Spark data={spark} color={sparkColor} />}
      </div>
    </div>
  )
}

export default function LiveMetricsStrip() {
  const captureStatus = useStore((s) => s.captureStatus)
  const baseline = useStore((s) => s.baseline)
  const alerts = useStore((s) => s.alerts)

  const [snapshot, setSnapshot] = useState(null)
  const [series,   setSeries]   = useState([])
  const [prevHourAlerts, setPrevHourAlerts] = useState(null)

  // Polling cadence is driven by the user's Display setting (1s/2s/5s/10s)
  const kpiRefreshMs = useStore((s) => s.kpiRefreshMs)
  useEffect(() => {
    let alive = true
    async function tick() {
      try {
        const r = await api.agg.throughput(15)
        if (alive) setSnapshot(r)
      } catch {}
      try {
        const s = await api.agg.throughputSeries(60, 1)
        if (alive) setSeries(s.rows || [])
      } catch {}
    }
    tick()
    const id = setInterval(tick, kpiRefreshMs || 2000)
    return () => { alive = false; clearInterval(id) }
  }, [kpiRefreshMs])

  const isRunning = captureStatus?.state === 'running'
  const flowsTotal = captureStatus?.flows_seen || 0
  const alertsTotal = captureStatus?.alerts_emitted || 0
  const pps = snapshot?.pps ?? 0
  const bps = snapshot?.bps ?? 0
  const fpsLive = snapshot?.fps ?? 0

  // Recent alerts and trend (last 5 minutes)
  const now = Date.now()
  const fiveMin = 5 * 60 * 1000
  const recent5m = alerts.filter((a) => (now - (a.timestamp_ms || 0)) < fiveMin)
  const recentCrit = recent5m.filter((a) => a.severity === 'CRITICAL').length
  const recentHigh = recent5m.filter((a) => a.severity === 'HIGH').length

  const flowsSpark = series.map((r) => r.fps || 0)
  const bpsSpark   = series.map((r) => (r.bps || 0) * 8 / 1_000_000) // Mbps

  // Simple trend: compare first half vs second half mean
  function trend(arr) {
    if (!arr || arr.length < 6) return null
    const half = Math.floor(arr.length / 2)
    const left = arr.slice(0, half)
    const right = arr.slice(half)
    const lm = left.reduce((s, v) => s + v, 0) / Math.max(1, left.length)
    const rm = right.reduce((s, v) => s + v, 0) / Math.max(1, right.length)
    if (lm === 0) return null
    return ((rm - lm) / lm) * 100
  }

  return (
    <div className="grid grid-cols-2 sm:grid-cols-2 lg:grid-cols-4 gap-3.5 px-6 pt-5">
      <Kpi
        icon={Activity}
        label="Flows / sec"
        value={fmtCompact(fpsLive)}
        sub="last 15s window"
        trend={trend(flowsSpark)}
        accent="var(--color-accent)"
        spark={flowsSpark}
      />
      <Kpi
        icon={Network}
        label="Throughput"
        value={fmtMbps(bps)}
        sub={`${fmtCompact(pps)} pps`}
        trend={trend(bpsSpark)}
        spark={bpsSpark}
      />
      <Kpi
        icon={ShieldAlert}
        label="Alerts (5m)"
        value={fmtNum(recent5m.length)}
        sub={`${recentHigh} high · ${recentCrit} critical`}
        accent={recentCrit > 0 ? 'var(--color-crit-dot)' : recentHigh > 0 ? 'var(--color-high-dot)' : undefined}
      />
      <Kpi
        icon={Gauge}
        label="Anomaly θ"
        value={baseline ? Number(baseline.engine_anomaly_threshold || 0).toFixed(2) : '—'}
        sub={baseline?.live_baseline ? `adaptive · n=${fmtNum(baseline.live_baseline.n_samples)} samples` : 'lab default'}
      />
    </div>
  )
}
