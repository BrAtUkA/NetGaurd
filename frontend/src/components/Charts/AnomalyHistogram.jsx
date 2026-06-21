import { useEffect, useState } from 'react'
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from 'recharts'
import { api } from '../../lib/api'
import { fmtNum } from '../../lib/format'
import ChartPanel from './ChartPanel'

const BUCKET_LABELS = {
  '0_1.0': '0–1',
  '1_3.0': '1–3',
  '3_5.0': '3–5',
  '5_7.0': '5–7',
  '7_10.0': '7–10',
  '10_15.0': '10–15',
  '15_30.0': '15–30',
  '30_1000000000.0': '30+',
}

function bucketLabel(b) {
  if (BUCKET_LABELS[b]) return BUCKET_LABELS[b]
  if (typeof b === 'number') return String(b)
  return String(b)
}

export default function AnomalyHistogram({ windowSeconds = 3600 }) {
  const [rows, setRows] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    let alive = true
    async function tick() {
      try {
        const r = await api.agg.anomalyHeatmap(windowSeconds)
        if (!alive) return
        // Mongo returns _id as either a number (lower bound) or "out_of_range"
        const shaped = (r.rows || []).map((row) => {
          const id = row._id
          let label
          if (typeof id === 'number') {
            // Map to ranges
            const ranges = {
              0: '0–1', 1: '1–3', 3: '3–5', 5: '5–7',
              7: '7–10', 10: '10–15', 15: '15–30',
            }
            label = ranges[id] || `${id}+`
          } else {
            label = bucketLabel(id)
          }
          return { range: label, count: row.count }
        })
        setRows(shaped)
        setError(null)
      } catch (e) { if (alive) setError(String(e.message || e)) }
    }
    tick()
    const id = setInterval(tick, 5000)
    return () => { alive = false; clearInterval(id) }
  }, [windowSeconds])

  return (
    <ChartPanel
      title="Anomaly distance histogram"
      right={
        <span className="font-mono normal-case tracking-normal text-[var(--color-text-faint)]">
          K-Means · last {Math.floor(windowSeconds / 60)}m
        </span>
      }
      height={170}
      loading={rows === null}
      error={error}
      empty={rows && rows.length === 0 ? 'no flows in window' : null}
    >
      <ResponsiveContainer width="100%" height={150}>
        <BarChart data={rows || []} margin={{ top: 4, right: 4, left: -28, bottom: 0 }}>
          <CartesianGrid stroke="var(--color-border)" strokeDasharray="0" vertical={false} />
          <XAxis
            dataKey="range"
            tick={{ fontSize: 9, fill: 'var(--color-text-faint)' }}
            tickLine={false}
            axisLine={{ stroke: 'var(--color-border)' }}
          />
          <YAxis
            tick={{ fontSize: 9, fill: 'var(--color-text-faint)' }}
            tickLine={false}
            axisLine={false}
            allowDecimals={false}
          />
          <Tooltip
            cursor={{ fill: 'var(--color-bg-hover)' }}
            contentStyle={{
              background: 'var(--color-bg-elevated)',
              border: '1px solid var(--color-border-strong)',
              fontFamily: 'IBM Plex Mono', fontSize: 11,
            }}
            formatter={(v) => [fmtNum(v), 'flows']}
          />
          <Bar
            dataKey="count"
            fill="var(--color-accent-dim)"
            stroke="var(--color-accent)"
            strokeWidth={1}
            isAnimationActive={false}
          />
        </BarChart>
      </ResponsiveContainer>
    </ChartPanel>
  )
}
