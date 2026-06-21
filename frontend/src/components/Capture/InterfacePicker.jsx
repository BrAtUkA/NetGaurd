import { useEffect, useRef, useState } from 'react'
import { ChevronDown, Check, Network } from 'lucide-react'
import { useStore } from '../../lib/store'

export default function InterfacePicker({
  value,
  onChange,
  disabled,
  compact = false,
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
  const interfaces = useStore((s) => s.interfaces)
  const fetchInterfaces = useStore((s) => s.fetchInterfaces)

  useEffect(() => {
    if (!interfaces || interfaces.length === 0) fetchInterfaces()
  }, [interfaces.length, fetchInterfaces])

  useEffect(() => {
    function onDoc(e) {
      if (ref.current && !ref.current.contains(e.target)) setOpen(false)
    }
    if (open) document.addEventListener('mousedown', onDoc)
    return () => document.removeEventListener('mousedown', onDoc)
  }, [open])

  // Keep physical interfaces near the top.
  const sorted = [...(interfaces || [])].sort((a, b) => {
    const aPhys = !/Local Area Connection|Pseudo|Tunneling|Adapter \(Kernel/i.test(a.name)
    const bPhys = !/Local Area Connection|Pseudo|Tunneling|Adapter \(Kernel/i.test(b.name)
    if (aPhys !== bPhys) return aPhys ? -1 : 1
    return a.name.localeCompare(b.name)
  })

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        disabled={disabled}
        onClick={() => setOpen(!open)}
        className={`btn ${compact ? '!h-8 !px-3 !text-[11.5px]' : 'min-w-[200px]'} justify-between gap-2`}
        title={value || 'Select interface'}
      >
        {compact ? <Network size={12} strokeWidth={1.7} /> : null}
        <span
          className="truncate text-left"
          style={{ color: value ? 'var(--color-text)' : 'var(--color-text-muted)' }}
        >
          {value || (compact ? 'iface' : 'select interface')}
        </span>
        <ChevronDown size={12} strokeWidth={1.6} className="opacity-60 shrink-0" />
      </button>

      {open && (
        <div
          className="absolute right-0 top-[calc(100%+4px)] z-40 w-[320px] max-h-[400px] overflow-y-auto card fade-in-up"
          style={{ boxShadow: 'var(--sh-lg)' }}
        >
          <div className="card-hd">
            <span className="card-hd-title">Network interfaces</span>
            <span className="card-hd-meta mono">{sorted.length}</span>
          </div>
          {sorted.length === 0 && (
            <div
              className="px-4 py-4 mono text-[12px]"
              style={{ color: 'var(--color-text-faint)' }}
            >
              loading…
            </div>
          )}
          <div className="py-1">
            {sorted.map((iface) => {
              const active = value === iface.name
              return (
                <button
                  type="button"
                  key={iface.guid}
                  onClick={() => {
                    onChange(iface.name)
                    setOpen(false)
                  }}
                  className="w-full flex items-center gap-2.5 px-4 py-2 text-left transition-colors group"
                  style={{
                    background: active ? 'var(--color-accent-soft)' : 'transparent',
                  }}
                  onMouseEnter={(e) => {
                    if (!active) e.currentTarget.style.background = 'var(--color-hover)'
                  }}
                  onMouseLeave={(e) => {
                    if (!active) e.currentTarget.style.background = 'transparent'
                  }}
                  title={iface.npf_device}
                >
                  <Check
                    size={12}
                    strokeWidth={2}
                    style={{
                      color: active ? 'var(--color-accent-ink)' : 'transparent',
                    }}
                  />
                  <div className="flex-1 min-w-0">
                    <div
                      className="text-[12.5px] truncate"
                      style={{ color: active ? 'var(--color-accent-ink)' : 'var(--color-text)' }}
                    >
                      {iface.name}
                    </div>
                    <div
                      className="text-[10px] mono truncate"
                      style={{ color: 'var(--color-text-faint)' }}
                    >
                      {iface.guid}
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
