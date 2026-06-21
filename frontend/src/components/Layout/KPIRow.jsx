import { useEffect, useState } from 'react'
import { Activity, ShieldAlert, Crosshair, Gauge } from 'lucide-react'
import { api } from '../../lib/api'
import { fmtNum } from '../../lib/format'
import { useStore } from '../../lib/store'

function KPICell({ icon: Icon, label, value, sub, tone = 'default' }) {
  const toneColor = {
    default: 'var(--color-text)',
    accent: 'var(--color-accent-bright)',
    warn: 'var(--color-medium)',
    danger: 'var(--color-critical)',
  }[tone]

  return (
    <div className="flex items-center gap-4 px-5 py-3 flex-1 min-w-0 border-r border-[var(--color-border)] last:border-r-0">
      <div className="w-7 h-7 flex items-center justify-center bg-[var(--color-bg-input)] border border-[var(--color-border-strong)] shrink-0">
        <Icon size={14} strokeWidth={1.6} className="text-[var(--color-text-muted)]" />
      </div>
      <div className="flex-1 min-w-0">
        <div className="label-eyebrow truncate">{label}</div>
        <div className="flex items-baseline gap-2 mt-0.5">
          <span
            className="kpi-value text-[22px] leading-none"
            style={{ color: toneColor }}
          >
            {value}
          </span>
          {sub && (
            <span className="font-mono text-[10.5px] text-[var(--color-text-faint)]">
              {sub}
            </span>
          )}
        </div>
      </div>
    </div>
  )
}

export default function KPIRow() {
  const [flowsLast5, setFlowsLast5] = useState(null)
  const [alertsLast5, setAlertsLast5] = useState(null)
  const [topCategory, setTopCategory] = useState(null)
  const baseline = useStore((s) => s.baseline)

  useEffect(() => {
    let alive = true
    async function tick() {
      try {
        const [fc, ar, cd] = await Promise.all([
          api.flows.count(300),
          api.agg.alertRate(300, 60),
          api.agg.categoryDistribution(300),
        ])
        if (!alive) return
        setFlowsLast5(fc.count ?? 0)
        const total = (ar.rows || []).reduce((s, b) => s + (b.alert_count || 0), 0)
        setAlertsLast5(total)
        const rows = (cd.rows || []).filter((r) => r.category !== 'BENIGN')
        rows.sort((a, b) => (b.count || 0) - (a.count || 0))
        setTopCategory(rows[0] || null)
      } catch {}
    }
    tick()
    const id = setInterval(tick, 5000)
    return () => { alive = false; clearInterval(id) }
  }, [])

  const lastBaseline = baseline?.live_baseline
  const baselineSub = lastBaseline
    ? `n=${lastBaseline.n_samples} · live`
    : 'lab default · waiting for live'
  const baselineValue = baseline
    ? Number(baseline.engine_anomaly_threshold || 0).toFixed(2)
    : '—'

  return (
    <div className="flex border-b border-[var(--color-border)] bg-[var(--color-bg-elevated)]/40">
      <KPICell
        icon={Activity}
        label="Flows · last 5m"
        value={fmtNum(flowsLast5)}
        sub={flowsLast5 != null ? '/ 5min' : ''}
      />
      <KPICell
        icon={ShieldAlert}
        label="Alerts · last 5m"
        value={fmtNum(alertsLast5)}
        sub={alertsLast5 != null ? '/ 5min' : ''}
        tone={alertsLast5 > 0 ? 'warn' : 'default'}
      />
      <KPICell
        icon={Crosshair}
        label="Top category · 5m"
        value={topCategory ? topCategory.category : '—'}
        sub={topCategory ? `${topCategory.count} alerts` : 'all benign'}
        tone={topCategory ? 'danger' : 'default'}
      />
      <KPICell
        icon={Gauge}
        label="Anomaly θ"
        value={baselineValue}
        sub={baselineSub}
        tone="accent"
      />
    </div>
  )
}
