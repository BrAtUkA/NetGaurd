import { X } from 'lucide-react'
import { useStore } from '../../lib/store'
import { severityColor } from '../../lib/format'
import CategoryDropdown from './CategoryDropdown'

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

export default function FilterChips({ inline = false }) {
  const filterCategories = useStore((s) => s.filterCategories)
  const filterSeverities = useStore((s) => s.filterSeverities)
  const toggleCat = useStore((s) => s.toggleFilterCategory)
  const toggleSev = useStore((s) => s.toggleFilterSeverity)
  const clear = useStore((s) => s.clearFilters)
  const clearCats = useStore((s) => s.clearFilterCategories)

  const anyActive = filterCategories.length > 0 || filterSeverities.length > 0

  return (
    <div className={`flex flex-wrap items-center gap-1.5 ${inline ? 'flex-1' : 'px-3 py-2 border-b border-[var(--color-border)]'}`}>
      {SEVERITIES.map((sev) => {
        const active = filterSeverities.includes(sev)
        return (
          <button
            key={sev}
            onClick={() => toggleSev(sev)}
            data-active={active}
            className="chip"
            style={
              active
                ? { background: 'var(--color-bg-input)', borderColor: severityColor(sev), color: severityColor(sev) }
                : undefined
            }
          >
            <span className="inline-block w-1.5 h-1.5 rounded-full" style={{ background: severityColor(sev) }} />
            {sev}
          </button>
        )
      })}

      <span className="mx-1 w-px h-4 bg-[var(--color-border)]" />

      <CategoryDropdown
        selected={filterCategories}
        onToggle={toggleCat}
        onClear={clearCats}
      />

      {anyActive && (
        <button
          onClick={clear}
          className="chip ml-auto !text-[var(--color-text-faint)] hover:!text-[var(--color-critical)] hover:!border-[var(--color-critical)]"
        >
          <X size={11} strokeWidth={2} />
          Clear all
        </button>
      )}
    </div>
  )
}
