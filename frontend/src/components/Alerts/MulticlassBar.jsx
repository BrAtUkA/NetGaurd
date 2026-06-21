import { categoryColor } from '../../lib/format'

export default function MulticlassBar({ probs, height = 5, showLegend = false, predictedClass }) {
  if (!probs || typeof probs !== 'object') return null

  const entries = Object.entries(probs)
    .map(([k, v]) => [k, Number(v)])
    .filter(([, v]) => v > 0.001)
    .sort((a, b) => b[1] - a[1])

  const total = entries.reduce((s, [, v]) => s + v, 0) || 1

  return (
    <div className="w-full">
      <div
        className="flex w-full overflow-hidden"
        style={{
          height,
          background: 'var(--color-card-2)',
          borderRadius: 999,
        }}
      >
        {entries.map(([cls, v]) => {
          const pct = (v / total) * 100
          if (pct < 0.4) return null
          return (
            <div
              key={cls}
              style={{
                width: `${pct}%`,
                background: categoryColor(cls),
                opacity: cls === predictedClass ? 1 : 0.5,
                transition: 'opacity 200ms ease',
              }}
              title={`${cls}: ${(v * 100).toFixed(2)}%`}
            />
          )
        })}
      </div>
      {showLegend && (
        <div className="mt-2.5 flex flex-wrap gap-x-3.5 gap-y-1.5">
          {entries.slice(0, 7).map(([cls, v]) => (
            <span key={cls} className="inline-flex items-center gap-1.5 text-[11.5px]">
              <span
                className="inline-block w-2 h-2"
                style={{ background: categoryColor(cls), borderRadius: 2 }}
              />
              <span style={{ color: 'var(--color-text-muted)' }}>{cls}</span>
              <span className="mono" style={{ color: 'var(--color-text)' }}>
                {(v * 100).toFixed(1)}%
              </span>
            </span>
          ))}
        </div>
      )}
    </div>
  )
}
