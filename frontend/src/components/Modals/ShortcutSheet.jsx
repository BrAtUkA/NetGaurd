import { X, Keyboard } from 'lucide-react'
import { useStore } from '../../lib/store'

/*
 * The `?` keyboard reference card. Rendered globally from App.jsx;
 * driven by the `shortcutSheetOpen` store flag.
 *
 * Kept deliberately small. The point is not to teach every shortcut
 * in the app (there aren't many) but to remind the operator they
 * exist and how the `g` chord works. The first time a user hits `?`
 * the sheet should make them think "oh, this app has shortcuts."
 */

const ROWS = [
  { group: 'Navigation', items: [
    { keys: ['g', 'a'], label: 'Go to Live monitor' },
    { keys: ['g', 'f'], label: 'Go to Forensics' },
    { keys: ['g', 'm'], label: 'Go to World map' },
    { keys: ['g', 's'], label: 'Open Settings' },
  ]},
  { group: 'Search & help', items: [
    { keys: ['/'], label: 'Focus the search box on this page' },
    { keys: ['?'], label: 'Open this shortcut sheet' },
    { keys: ['Esc'], label: 'Close modal / cancel' },
  ]},
  { group: 'Mouse', items: [
    { keys: ['Right click'], label: 'Open IP context menu (anywhere an IP is shown)' },
  ]},
]

export default function ShortcutSheet() {
  const open  = useStore((s) => s.shortcutSheetOpen)
  const close = () => useStore.getState().setShortcutSheetOpen(false)
  if (!open) return null
  return (
    <div className="modal-backdrop" onClick={close}>
      <div
        className="modal-window"
        onClick={(e) => e.stopPropagation()}
        style={{
          width: 'min(540px, 92vw)',
          height: 'auto',
          maxHeight: '86vh',
          display: 'flex',
          flexDirection: 'column',
          overflow: 'hidden',
        }}
      >
        {/* Header */}
        <div
          style={{
            padding: '18px 22px 14px',
            borderBottom: '1px solid var(--color-divider)',
            display: 'flex',
            alignItems: 'center',
            gap: 12,
            background: 'linear-gradient(180deg, var(--color-card-2), transparent)',
          }}
        >
          <Keyboard size={16} strokeWidth={1.7} style={{ color: 'var(--color-text-muted)' }} />
          <span className="font-semibold" style={{ fontSize: 15, letterSpacing: '-0.01em' }}>
            Keyboard shortcuts
          </span>
          <button
            type="button"
            onClick={close}
            aria-label="Close"
            className="btn btn-ghost ml-auto"
            style={{ width: 32, height: 32, padding: 0 }}
          >
            <X size={14} strokeWidth={1.8} />
          </button>
        </div>

        {/* Groups */}
        <div
          style={{
            padding: '8px 22px 20px',
            overflowY: 'auto',
            display: 'flex',
            flexDirection: 'column',
            gap: 20,
          }}
        >
          {ROWS.map((g) => (
            <div key={g.group}>
              <div
                className="text-[10.5px] uppercase tracking-[0.06em] font-semibold mb-2.5 mt-4"
                style={{ color: 'var(--color-text-faint)' }}
              >
                {g.group}
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {g.items.map((row) => (
                  <div
                    key={row.keys.join('+') + row.label}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 16,
                    }}
                  >
                    <span style={{ color: 'var(--color-text)', fontSize: 12.5 }}>
                      {row.label}
                    </span>
                    <span style={{ display: 'inline-flex', gap: 4 }}>
                      {row.keys.map((k, idx) => (
                        <Kbd key={`${k}-${idx}`}>{k}</Kbd>
                      ))}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>

        {/* Footer hint */}
        <div
          style={{
            borderTop: '1px solid var(--color-divider)',
            padding: '10px 22px',
            fontSize: 11,
            color: 'var(--color-text-faint)',
            background: 'var(--color-card)',
          }}
        >
          Press <Kbd inline>g</Kbd> then a second key within a second to navigate.
          Shortcuts ignore text inputs.
        </div>
      </div>
    </div>
  )
}

function Kbd({ children, inline = false }) {
  return (
    <span
      className="mono"
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        minWidth: inline ? 18 : 22,
        height: inline ? 17 : 22,
        padding: '0 6px',
        margin: inline ? '0 2px' : 0,
        fontSize: inline ? 10.5 : 11,
        fontWeight: 600,
        color: 'var(--color-text)',
        background: 'var(--color-card-2)',
        border: '1px solid var(--color-border)',
        borderRadius: 4,
        boxShadow: 'inset 0 -1px 0 var(--color-border)',
        verticalAlign: inline ? '1px' : 'baseline',
      }}
    >
      {children}
    </span>
  )
}
