import { useEffect, useRef, useState } from 'react'
import { ChevronDown, Check, X, Filter } from 'lucide-react'
import { categoryColor } from '../../lib/format'

const CATEGORIES = [
  'DDoS', 'DoS', 'PortScan', 'BruteForce',
  'Bot', 'WebAttack', 'Infiltration', 'UNKNOWN_ATTACK',
]

export default function CategoryDropdown({ selected, onToggle, onClear }) {
  const [open, setOpen] = useState(false)
  const ref = useRef(null)

  useEffect(() => {
    if (!open) return
    function onDoc(e) {
      if (ref.current && !ref.current.contains(e.target)) setOpen(false)
    }
    function onEsc(e) { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', onDoc)
    document.addEventListener('keydown', onEsc)
    return () => {
      document.removeEventListener('mousedown', onDoc)
      document.removeEventListener('keydown', onEsc)
    }
  }, [open])

  const count = selected.length
  const label = count === 0 ? 'Categories'
    : count === 1 ? selected[0]
    : `${count} categories`

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        data-active={count > 0}
        className="chip shrink-0"
        style={{ height: 22, padding: '0 8px', fontSize: 11, gap: 4 }}
        title="Filter by attack category"
      >
        <Filter size={10} strokeWidth={1.8} />
        <span>{label}</span>
        <ChevronDown
          size={11}
          strokeWidth={1.7}
          style={{ transform: open ? 'rotate(180deg)' : 'none', transition: 'transform 160ms ease' }}
        />
      </button>

      {open && (
        <div
          className="absolute z-50 left-0 top-[calc(100%+6px)] min-w-[220px] rounded-lg fade-in-up overflow-hidden"
          style={{
            background: 'var(--color-card)',
            border: '1px solid var(--color-border-strong)',
            boxShadow: 'var(--sh-lg)',
          }}
        >
          <div
            className="flex items-center justify-between px-3 py-2 border-b"
            style={{ borderColor: 'var(--color-divider)' }}
          >
            <span className="eyebrow">Attack categories</span>
            {count > 0 && (
              <button
                type="button"
                onClick={onClear}
                className="inline-flex items-center gap-1 text-[10.5px]"
                style={{ color: 'var(--color-text-faint)' }}
              >
                <X size={10} strokeWidth={2} />
                Clear
              </button>
            )}
          </div>
          <ul className="py-1 max-h-[280px] overflow-y-auto">
            {CATEGORIES.map((cat) => {
              const active = selected.includes(cat)
              const color = categoryColor(cat)
              return (
                <li key={cat}>
                  <button
                    type="button"
                    onClick={() => onToggle(cat)}
                    className="w-full flex items-center gap-2.5 px-3 py-1.5 text-[12px] text-left"
                    style={{
                      color: active ? 'var(--color-text)' : 'var(--color-text-muted)',
                      background: 'transparent',
                      transition: 'background 140ms ease',
                    }}
                    onMouseEnter={(e) => e.currentTarget.style.background = 'var(--color-hover)'}
                    onMouseLeave={(e) => e.currentTarget.style.background = 'transparent'}
                  >
                    <span
                      className="w-[14px] h-[14px] rounded-[3px] border flex items-center justify-center shrink-0"
                      style={{
                        background: active ? color : 'transparent',
                        borderColor: active ? color : 'var(--color-border-strong)',
                      }}
                    >
                      {active && <Check size={10} strokeWidth={3} style={{ color: 'white' }} />}
                    </span>
                    <span
                      className="w-1.5 h-1.5 rounded-full shrink-0"
                      style={{ background: color, opacity: active ? 1 : 0.5 }}
                    />
                    {cat}
                  </button>
                </li>
              )
            })}
          </ul>
        </div>
      )}
    </div>
  )
}
