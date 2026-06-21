import { useEffect, useMemo, useState } from 'react'
import { Inbox, Play, Activity, X } from 'lucide-react'
import AlertRow from './AlertRow'
import CategoryDropdown from './CategoryDropdown'
import FlowRow from './FlowRow'
import FlowDetail from './FlowDetail'
import EmptyState from '../Empty/EmptyState'
import { useStore } from '../../lib/store'
import { api } from '../../lib/api'
import { fmtNum } from '../../lib/format'

const VIEW_MODES = [
  { id: 'alerts', label: 'Alerts' },
  { id: 'all',    label: 'All' },
  { id: 'benign', label: 'Benign' },
]

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

// Flow-display modes when the user is on the All/Benign tabs.
//   live       — 15s rolling window; older flows fall off the list.
//   accumulate — flows arriving from now on stay in the list, cap 500.
//   all        — same as accumulate but pre-seeded with the last hour
//                of flows and a higher cap (5000) so the user sees a
//                full session history.
const FLOW_MODES = [
  { id: 'live',       label: 'Live',
    hint: 'Rolling 15s window — older flows fall off' },
  { id: 'accumulate', label: 'Accumulate',
    hint: 'Flows accumulate from now on — cap 500' },
  { id: 'all',        label: 'All',
    hint: 'All flows this session — last hour pre-loaded, cap 5000' },
]

const CAP_ACCUMULATE = 500
const CAP_ALL = 5000

const flowKey = (f) =>
  f._id || `${f.timestamp_ms}-${f.src_ip}-${f.dst_ip}-${f.src_port}-${f.dst_port}`

export default function AlertFeed({ onSelect, selectedId }) {
  const alerts = useStore((s) => s.alerts)
  const filterCategories = useStore((s) => s.filterCategories)
  const filterSeverities = useStore((s) => s.filterSeverities)
  const toggleSev = useStore((s) => s.toggleFilterSeverity)
  const toggleCat = useStore((s) => s.toggleFilterCategory)
  const clearCats = useStore((s) => s.clearFilterCategories)
  const clearSevs = useStore((s) => s.clearFilterSeverities)
  const clearAll  = useStore((s) => s.clearFilters)
  const wsState = useStore((s) => s.wsState)
  const loadInitialAlerts = useStore((s) => s.loadInitialAlerts)
  const captureRunning = useStore((s) => s.captureStatus?.state === 'running')
  const setSelectedAlertId = useStore((s) => s.setSelectedAlertId)

  const defaultFeedView = useStore((s) => s.defaultFeedView)
  const [viewMode, setViewMode] = useState(defaultFeedView || 'alerts')
  // Live rolling-window flows (15s).
  const [flows, setFlows] = useState([])
  // Accumulated flows — shared between 'accumulate' and 'all' modes,
  // capped differently per mode. Stays put across mode flips so the
  // user doesn't lose context when toggling Accumulate ↔ All.
  const [accFlows, setAccFlows] = useState([])
  const [flowMode, setFlowMode] = useState('live')
  // The flow row the user clicked, if any. While set, the card shows
  // FlowDetail in place of the feed. We keep the feed state mounted
  // (this component stays alive) so the accumulated buffer survives.
  const [selectedFlow, setSelectedFlow] = useState(null)

  useEffect(() => { loadInitialAlerts() }, [loadInitialAlerts])

  // Reset the flow buffers whenever the user leaves and re-enters the
  // flow view, so a fresh visit starts clean. Also drop any selected
  // flow card so we don't strand the user inside a detail view when
  // they switch tabs.
  useEffect(() => {
    if (viewMode === 'alerts') return
    setAccFlows([])
    setFlows([])
    setSelectedFlow(null)
  }, [viewMode])

  // Polling loop — refreshes the visible flow set every 1.5s.
  // 'live'       — replaces `flows` with a fresh 15s snapshot.
  // 'accumulate' — appends never-seen flows to `accFlows` (cap 500).
  // 'all'        — on first activation, pre-seeds `accFlows` with up
  //                to the last hour of history; then accumulates with
  //                a higher cap (5000).
  useEffect(() => {
    if (viewMode === 'alerts') return
    let alive = true
    let preloaded = flowMode !== 'all'  // 'all' triggers an initial big fetch

    async function tick() {
      try {
        let r
        if (!preloaded) {
          // 'all' initial seed: last hour of flows, up to 2000 rows.
          r = await api.flows.recent(3600, 2000)
          preloaded = true
        } else {
          const window = flowMode === 'live' ? 15 : 5
          r = await api.flows.recent(window, 200)
        }
        if (!alive) return
        const fresh = r.flows || []
        if (flowMode === 'live') {
          setFlows(fresh)
          return
        }
        const cap = flowMode === 'all' ? CAP_ALL : CAP_ACCUMULATE
        // Pure functional setter — dedup against `prev` only, never
        // touch any external state. This is the StrictMode-safe shape:
        // if React runs the updater twice the inputs and outputs are
        // identical, so the second call yields the same array.
        setAccFlows((prev) => {
          if (fresh.length === 0) return prev
          const existing = new Set(prev.map(flowKey))
          const newOnes = []
          for (const f of fresh) {
            if (!existing.has(flowKey(f))) newOnes.push(f)
          }
          if (newOnes.length === 0) return prev
          const next = [...newOnes, ...prev]
          next.sort((a, b) => (b.timestamp_ms || 0) - (a.timestamp_ms || 0))
          return next.length > cap ? next.slice(0, cap) : next
        })
      } catch {}
    }
    tick()
    const id = setInterval(tick, 1500)
    return () => { alive = false; clearInterval(id) }
  }, [viewMode, flowMode])

  // Switching from 'all' down to 'accumulate' should trim to the
  // smaller cap so the count display matches reality.
  useEffect(() => {
    if (flowMode !== 'accumulate') return
    setAccFlows((prev) => prev.length > CAP_ACCUMULATE ? prev.slice(0, CAP_ACCUMULATE) : prev)
  }, [flowMode])

  const displayed = useMemo(() => {
    if (viewMode === 'alerts') {
      return alerts.filter((a) => {
        if (filterCategories.length && !filterCategories.includes(a.category)) return false
        if (filterSeverities.length && !filterSeverities.includes(a.severity)) return false
        return true
      })
    }
    const source = flowMode === 'live' ? flows : accFlows
    if (viewMode === 'benign') return source.filter((f) => f.category === 'BENIGN')
    return source
  }, [viewMode, alerts, flows, accFlows, flowMode, filterCategories, filterSeverities])

  const select = onSelect || setSelectedAlertId
  const sel = selectedId

  const anyFilterActive = filterCategories.length > 0 || filterSeverities.length > 0

  function clearAccumulation() {
    setAccFlows([])
  }

  const accCap = flowMode === 'all' ? CAP_ALL : CAP_ACCUMULATE

  // Patch a flow's feedback in the buffers + selectedFlow so the
  // row dot updates and a reopen still shows the saved state.
  function applyFlowFeedback(flowId, feedback) {
    const patch = (arr) => arr.map((f) =>
      f._id === flowId ? { ...f, feedback } : f,
    )
    setAccFlows((prev) => patch(prev))
    setFlows((prev) => patch(prev))
    setSelectedFlow((prev) =>
      prev && prev._id === flowId ? { ...prev, feedback } : prev,
    )
  }

  // When a flow row is selected (only possible from the All/Benign
  // views), replace the feed UI with the FlowDetail card. We don't
  // unmount AlertFeed itself — that would dump the accumulated
  // buffer — we just swap the inner card contents.
  if (selectedFlow) {
    return (
      <FlowDetail
        flow={selectedFlow}
        onClose={() => setSelectedFlow(null)}
        onFeedbackChange={applyFlowFeedback}
      />
    )
  }

  return (
    <div
      className="card flex flex-col h-full w-full min-w-0 overflow-hidden"
    >
      {/* Title */}
      <div className="card-hd" style={{ paddingBottom: 14 }}>
        <div className="flex items-center gap-2.5">
          <span className="card-hd-title">Live feed</span>
          {wsState === 'open' && captureRunning && <span className="live-dot" />}
        </div>
        <span className="card-hd-meta mono">
          {fmtNum(displayed.length)} {viewMode === 'alerts' ? 'alerts' : 'flows'}
        </span>
      </div>

      {/* Filter bar */}
      <div
        className="flex items-center gap-2 px-4 py-3 border-b min-w-0"
        style={{ borderColor: 'var(--color-divider)' }}
      >
        {/* View segmented control */}
        <div
          className="inline-flex rounded-full p-[2px] gap-[2px] shrink-0"
          style={{ background: 'var(--color-card-2)', border: '1px solid var(--color-border)' }}
        >
          {VIEW_MODES.map((m) => {
            const active = viewMode === m.id
            return (
              <button
                key={m.id}
                onClick={() => setViewMode(m.id)}
                className="h-6 px-2 text-[11px] font-medium rounded-full"
                style={{
                  background: active ? 'var(--color-card)' : 'transparent',
                  color: active ? 'var(--color-text)' : 'var(--color-text-muted)',
                  boxShadow: active ? 'var(--sh-xs)' : 'none',
                  border: 'none',
                  cursor: 'pointer',
                }}
              >
                {m.label}
              </button>
            )
          })}
        </div>

        <div className="w-px h-4 shrink-0" style={{ background: 'var(--color-border)' }} />

        {viewMode === 'alerts' ? (
          <div className="flex items-center gap-1 flex-nowrap min-w-0">
            {SEVERITIES.map((s) => {
              const active = filterSeverities.includes(s)
              return (
                <button
                  key={s}
                  className="chip shrink-0"
                  data-sev={s}
                  data-active={active}
                  onClick={() => toggleSev(s)}
                  style={{ height: 22, padding: '0 7px', fontSize: 11, gap: 4 }}
                  title={s}
                >
                  <span
                    className="dot"
                    style={{ width: 6, height: 6, borderRadius: 999, background: 'var(--sev-dot)' }}
                  />
                  {s.charAt(0) + s.slice(1).toLowerCase()}
                </button>
              )
            })}
            <CategoryDropdown
              selected={filterCategories}
              onToggle={toggleCat}
              onClear={clearCats}
            />
            {anyFilterActive && (
              <button
                className="chip shrink-0"
                style={{ height: 22, padding: '0 7px', fontSize: 11 }}
                onClick={clearAll}
                title="Clear all filters"
              >
                <X size={10} strokeWidth={2} />
              </button>
            )}
          </div>
        ) : (
          <div className="flex items-center gap-2 ml-auto">
            <div
              className="inline-flex rounded-full p-[2px] gap-[2px] shrink-0"
              style={{ background: 'var(--color-card-2)', border: '1px solid var(--color-border)' }}
            >
              {FLOW_MODES.map((m) => {
                const active = flowMode === m.id
                return (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => setFlowMode(m.id)}
                    title={m.hint}
                    className="h-6 px-2.5 text-[11px] font-medium rounded-full"
                    style={{
                      background: active ? 'var(--color-card)' : 'transparent',
                      color: active ? 'var(--color-text)' : 'var(--color-text-muted)',
                      boxShadow: active ? 'var(--sh-xs)' : 'none',
                      border: 'none',
                      cursor: 'pointer',
                    }}
                  >
                    {m.label}
                  </button>
                )
              })}
            </div>
            {flowMode !== 'live' && accFlows.length > 0 && (
              <button
                type="button"
                onClick={clearAccumulation}
                className="text-[10.5px] hover:underline"
                style={{ color: 'var(--color-text-faint)' }}
                title="Clear accumulated flows"
              >
                clear
              </button>
            )}
            <span className="text-[10.5px] mono ml-auto" style={{ color: 'var(--color-text-faint)' }}>
              {flowMode === 'live'
                ? 'last 15s'
                : `${accFlows.length}/${accCap}`}
            </span>
          </div>
        )}
      </div>

      {/* Scrollable list */}
      <div className="flex-1 min-h-0 overflow-y-auto">
        {displayed.length === 0 && (
          <FeedEmptyState
            viewMode={viewMode}
            captureRunning={captureRunning}
            alertsCount={alerts.length}
          />
        )}

        {viewMode === 'alerts' &&
          displayed.map((alert) => (
            <AlertRow
              key={alert._id || `${alert.timestamp_ms}-${alert.flow_id}`}
              alert={alert}
              selected={sel === alert._id}
              onSelect={(id) => select(sel === id ? null : id)}
            />
          ))}

        {viewMode !== 'alerts' &&
          displayed.map((flow, i) => (
            <FlowRow
              key={`${flow._id || i}-${flow.timestamp_ms}`}
              flow={flow}
              onSelect={setSelectedFlow}
            />
          ))}
      </div>
    </div>
  )
}

// Pulled out so the EmptyState contract stays clean and so the
// "Open demo mode" callback can hit the store without polluting the
// main component.
function FeedEmptyState({ viewMode, captureRunning, alertsCount }) {
  const setDemoMode = useStore((s) => s.setDemoMode)
  const openDemo = { label: 'Open Demo mode', icon: Play, onClick: () => setDemoMode(true) }

  if (viewMode === 'alerts') {
    if (alertsCount === 0) {
      return captureRunning ? (
        <EmptyState
          icon={Activity}
          title="All quiet"
          hint="Capture is running but nothing has tripped the detectors yet. Want to see detection live? Run a scenario from Demo mode."
          action={openDemo}
        />
      ) : (
        <EmptyState
          icon={Inbox}
          title="No alerts yet"
          hint="Capture is idle. Start it from the top bar, or run a Demo mode scenario to see how NetGuard reacts to real attack traffic."
          action={openDemo}
        />
      )
    }
    return (
      <EmptyState
        icon={Inbox}
        title="No alerts match these filters"
        hint="Clear the active severity or category filters to see everything."
      />
    )
  }

  // Flow views (All / Benign)
  return captureRunning ? (
    <EmptyState
      icon={Activity}
      title="Waiting for flows"
      hint="NFStream needs a few seconds to finalise the first flows after a packet arrives."
    />
  ) : (
    <EmptyState
      icon={Inbox}
      title="No flows captured"
      hint="Start a capture from the top bar to begin watching traffic, or run Demo mode to replay a recorded scenario."
      action={openDemo}
    />
  )
}
