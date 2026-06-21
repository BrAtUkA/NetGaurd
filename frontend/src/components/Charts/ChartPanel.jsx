// Wrapper for an analytics card: title bar + body + state.

export default function ChartPanel({ title, right, children, height = 200, loading, empty, error }) {
  return (
    <div className="card flex flex-col">
      <div className="card-hd">
        <span className="card-hd-title">{title}</span>
        {right && (typeof right === 'string'
          ? <span className="card-hd-meta">{right}</span>
          : right
        )}
      </div>
      <div
        className="flex-1 px-5 pt-4 pb-4 relative"
        style={{ minHeight: height }}
      >
        {loading && (
          <div
            className="absolute inset-0 flex items-center justify-center text-[12px]"
            style={{ color: 'var(--color-text-faint)' }}
          >
            Loading…
          </div>
        )}
        {error && !loading && (
          <div
            className="absolute inset-0 flex items-center justify-center text-[12px]"
            style={{ color: 'var(--color-crit-ink)' }}
          >
            {error}
          </div>
        )}
        {empty && !loading && !error && (
          <div
            className="absolute inset-0 flex items-center justify-center text-[12px]"
            style={{ color: 'var(--color-text-faint)' }}
          >
            {empty}
          </div>
        )}
        {!loading && !error && !empty && children}
      </div>
    </div>
  )
}
