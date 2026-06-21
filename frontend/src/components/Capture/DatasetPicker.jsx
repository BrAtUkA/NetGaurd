import { useEffect, useRef, useState } from 'react'
import { ChevronDown, Check, Database } from 'lucide-react'
import { useStore } from '../../lib/store'

export default function DatasetPicker({
  value,
  onChange,
  disabled,
  open: openProp,
  onOpenChange,
}) {
  const [internalOpen, setInternalOpen] = useState(false)
  const isControlled = typeof openProp === 'boolean'
  const open = isControlled ? openProp : internalOpen
  const setOpen = (v) => {
    if (isControlled) onOpenChange?.(v)
    else setInternalOpen(v)
  }

  const ref = useRef(null)
  const datasets = useStore((s) => s.replayDatasets)
  const fetchReplayMeta = useStore((s) => s.fetchReplayMeta)

  useEffect(() => {
    if (!datasets || datasets.length === 0) fetchReplayMeta()
  }, [datasets.length, fetchReplayMeta])

  useEffect(() => {
    function onDoc(e) {
      if (ref.current && !ref.current.contains(e.target)) setOpen(false)
    }
    if (open) document.addEventListener('mousedown', onDoc)
    return () => document.removeEventListener('mousedown', onDoc)
  }, [open])

  const current = datasets.find((d) => d.id === value)
  const label = current ? current.name : 'select dataset'

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        disabled={disabled}
        onClick={() => setOpen(!open)}
        className="btn !h-8 !px-3 !text-[11.5px] justify-between gap-2"
        title={current?.description || 'Pick a replay dataset'}
      >
        <Database size={12} strokeWidth={1.7} />
        <span
          className="truncate text-left max-w-[180px]"
          style={{ color: value ? 'var(--color-text)' : 'var(--color-text-muted)' }}
        >
          {label}
        </span>
        <ChevronDown size={12} strokeWidth={1.6} className="opacity-60 shrink-0" />
      </button>

      {open && (
        <div
          className="absolute right-0 top-[calc(100%+4px)] z-40 w-[420px] max-h-[440px] overflow-y-auto card fade-in-up"
          style={{ boxShadow: 'var(--sh-lg)' }}
        >
          <div className="card-hd">
            <span className="card-hd-title">Replay datasets</span>
            <span className="card-hd-meta mono">{datasets.length}</span>
          </div>
          {datasets.length === 0 && (
            <div
              className="px-4 py-4 mono text-[12px]"
              style={{ color: 'var(--color-text-faint)' }}
            >
              loading…
            </div>
          )}
          <div className="py-1">
            {datasets.map((d) => {
              const active = value === d.id
              return (
                <button
                  type="button"
                  key={d.id}
                  onClick={() => { onChange(d.id); setOpen(false) }}
                  className="w-full text-left px-4 py-3 transition-colors"
                  style={{
                    background: active ? 'var(--color-accent-soft)' : 'transparent',
                    borderBottom: '1px solid var(--color-divider)',
                  }}
                  onMouseEnter={(e) => { if (!active) e.currentTarget.style.background = 'var(--color-hover)' }}
                  onMouseLeave={(e) => { if (!active) e.currentTarget.style.background = 'transparent' }}
                >
                  <div className="flex items-start gap-2.5">
                    <Check
                      size={12}
                      strokeWidth={2}
                      className="mt-1 shrink-0"
                      style={{ color: active ? 'var(--color-accent-ink)' : 'transparent' }}
                    />
                    <div className="flex-1 min-w-0">
                      <div
                        className="text-[12.5px] font-medium"
                        style={{ color: active ? 'var(--color-accent-ink)' : 'var(--color-text)' }}
                      >
                        {d.name}
                      </div>
                      <div
                        className="text-[11.5px] mt-0.5"
                        style={{ color: 'var(--color-text-muted)' }}
                      >
                        {d.description}
                      </div>
                      <div className="flex items-center gap-3 mt-1">
                        <span
                          className="text-[10.5px] mono px-1.5 py-[1px] rounded-full"
                          style={{ background: 'var(--color-card-2)', color: 'var(--color-text-faint)' }}
                        >
                          {d.attack_focus}
                        </span>
                        <span className="text-[10.5px] mono" style={{ color: 'var(--color-text-faint)' }}>
                          ~{d.approx_flows} flows
                        </span>
                      </div>
                    </div>
                  </div>
                </button>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}
