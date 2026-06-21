import { useEffect, useMemo, useState } from 'react'
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend,
} from 'recharts'
import { api } from '../../lib/api'
import { categoryColor, categorySortKey, fmtTimeShort } from '../../lib/format'
import ChartPanel from './ChartPanel'

export default function ConfidenceTrend({ windowSeconds = 3600, bucketSeconds = 300 }) {
  const [raw, setRaw] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    let alive = true
    async function tick() {
      try {
        const r = await api.agg.confidenceTrend(windowSeconds, bucketSeconds)
        if (!alive) return
        setRaw(r.rows || [])
        setError(null)
      } catch (e) { if (alive) setError(String(e.message || e)) }
    }
    tick()
    const id = setInterval(tick, 6000)
    return () => { alive = false; clearInterval(id) }
  }, [windowSeconds, bucketSeconds])

  const { data, categories } = useMemo(() => {
    if (!raw) return { data: null, categories: [] }
    const map = new Map()
    const cats = new Set()
    for (const row of raw) {
      if (!row.category || row.category === 'BENIGN') continue
      cats.add(row.category)
      const ts = new Date(row.bucket_start).getTime()
      if (!map.has(ts)) map.set(ts, { t: ts })
      map.get(ts)[row.category] = row.mean_confidence
    }
    // Stable category order — colors won't appear to swap between refreshes
    const sorted = [...cats].sort((a, b) => categorySortKey(a) - categorySortKey(b))
    return {
      data: [...map.values()].sort((a, b) => a.t - b.t),
      categories: sorted.slice(0, 6),
    }
  }, [raw])

  return (
    <ChartPanel
      title="Confidence trend"
      right={`${Math.floor(windowSeconds / 60)}m · ${Math.floor(bucketSeconds / 60)}m bins`}
      height={200}
      loading={data === null}
      error={error}
      empty={data && data.length === 0 ? 'no attack alerts to trend' : null}
    >
      <ResponsiveContainer width="100%" height={180}>
        <LineChart data={data || []} margin={{ top: 4, right: 4, left: -28, bottom: 4 }}>
          <CartesianGrid stroke="var(--color-border)" strokeDasharray="0" vertical={false} />
          <XAxis
            dataKey="t"
            type="number"
            domain={['dataMin', 'dataMax']}
            tickFormatter={(v) => fmtTimeShort(v)}
            tickLine={false}
            axisLine={{ stroke: 'var(--color-border)' }}
            tick={{ fontSize: 9.5, fill: 'var(--color-text-faint)' }}
            minTickGap={50}
          />
          <YAxis
            domain={[0, 1]}
            ticks={[0, 0.25, 0.5, 0.75, 1]}
            tickFormatter={(v) => `${(v * 100).toFixed(0)}%`}
            tickLine={false}
            axisLine={false}
            tick={{ fontSize: 9.5, fill: 'var(--color-text-faint)' }}
          />
          <Tooltip
            contentStyle={{
              background: 'var(--color-bg-elevated-2)',
              border: '1px solid var(--color-border-strong)',
              borderRadius: 4,
              fontFamily: 'IBM Plex Mono', fontSize: 11,
            }}
            labelFormatter={(v) => fmtTimeShort(v)}
            formatter={(v) => [`${(Number(v) * 100).toFixed(1)}%`]}
          />
          <Legend
            iconType="square"
            wrapperStyle={{ fontFamily: 'IBM Plex Sans', fontSize: 10.5 }}
          />
          {categories.map((c) => (
            <Line
              key={c}
              type="monotone"
              dataKey={c}
              stroke={categoryColor(c)}
              strokeWidth={1.5}
              dot={false}
              connectNulls
              isAnimationActive={false}
            />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </ChartPanel>
  )
}
