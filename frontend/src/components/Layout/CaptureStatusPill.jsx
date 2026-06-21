import { useEffect, useState } from 'react'
import { Play, Square, Database } from 'lucide-react'
import InterfacePicker from '../Capture/InterfacePicker'
import DatasetPicker from '../Capture/DatasetPicker'
import { api } from '../../lib/api'
import { useStore } from '../../lib/store'

export default function CaptureStatusPill() {
  const captureStatus = useStore((s) => s.captureStatus)
  const fetchCaptureStatus = useStore((s) => s.fetchCaptureStatus)
  const demoMode = useStore((s) => s.demoMode)
  const modelTrack = useStore((s) => s.modelTrack)
  const replaySpeed = useStore((s) => s.replaySpeed)
  const fetchReplayMeta = useStore((s) => s.fetchReplayMeta)
  const replayDatasets = useStore((s) => s.replayDatasets)

  const [picked, setPicked] = useState(null)        // interface name OR dataset_id depending on mode
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const [pickerOpen, setPickerOpen] = useState(false)

  useEffect(() => { fetchReplayMeta() }, [fetchReplayMeta])
  // Clear picked selection when mode changes — selections aren't cross-compatible
  useEffect(() => { setPicked(null) }, [demoMode])

  const isRunning  = captureStatus?.state === 'running'
  const isStopping = captureStatus?.state === 'stopping'
  const isCrashed  = captureStatus?.state === 'crashed'
  const isFinished = captureStatus?.state === 'finished'

  // In demo mode, the "interface" field carries the replay dataset id as
  // "replay:<id>". Strip the prefix for display.
  const liveLabel = (() => {
    const iface = captureStatus?.interface || picked
    if (!iface) return null
    if (demoMode) {
      const id = iface.startsWith('replay:') ? iface.slice('replay:'.length) : iface
      const ds = replayDatasets.find((d) => d.id === id)
      return ds ? ds.name : id
    }
    return iface
  })()

  async function start() {
    if (!picked && !captureStatus?.interface) {
      setPickerOpen(true)
      setErr(demoMode ? 'Pick a dataset first' : 'Pick an interface first')
      setTimeout(() => setErr(null), 2500)
      return
    }
    setBusy(true); setErr(null)
    try {
      const sel = picked || (captureStatus?.interface || '').replace(/^replay:/, '')
      if (demoMode) {
        await api.replay.start(sel, modelTrack, replaySpeed)
      } else {
        await api.capture.start(sel, null, modelTrack)
      }
      await fetchCaptureStatus()
    } catch (e) { setErr(String(e.message || e)) }
    finally { setBusy(false) }
  }

  async function stop() {
    setBusy(true); setErr(null)
    try {
      if (demoMode) await api.replay.stop()
      else          await api.capture.stop()
      await fetchCaptureStatus()
    } catch (e) { setErr(String(e.message || e)) }
    finally { setBusy(false) }
  }

  let stateLabel = 'Idle'
  if (isRunning)   stateLabel = demoMode ? 'Replaying' : 'Capturing'
  else if (isCrashed)  stateLabel = 'Crashed'
  else if (isStopping) stateLabel = 'Stopping'
  else if (isFinished) stateLabel = 'Replay done'
  const stateColor = isRunning ? 'var(--color-low-ink)'
    : isCrashed ? 'var(--color-crit-ink)'
    : 'var(--color-text-muted)'

  const modeBadge = demoMode ? (
    <span
      className="inline-flex items-center gap-1 px-2 py-[2px] rounded-full text-[10.5px] font-semibold"
      style={{ background: 'var(--color-accent-soft)', color: 'var(--color-accent-ink)', letterSpacing: '0.02em' }}
      title="Demo mode is ON — Start will replay a recorded dataset, not capture on a NIC."
    >
      <Database size={9} strokeWidth={2} />
      DEMO
    </span>
  ) : null

  return (
    <div className="relative flex items-center gap-2">
      <div
        className="inline-flex items-center gap-2.5 h-8 pr-1.5 pl-3 rounded-full"
        style={{
          background: isRunning ? 'var(--color-low-bg)'
                    : isCrashed ? 'var(--color-crit-bg)'
                    : 'var(--color-card-2)',
          border: '1px solid ' + (isRunning || isCrashed ? 'transparent' : 'var(--color-border)'),
        }}
      >
        {isRunning ? (
          <span className="live-dot" />
        ) : (
          <span
            className="w-2 h-2 rounded-full"
            style={{
              background: isCrashed ? 'var(--color-crit-dot)' : 'var(--color-text-disabled)',
              animation: isCrashed ? 'soft-pulse 2.2s ease-in-out infinite' : 'none',
            }}
          />
        )}
        <span className="text-[12.5px] font-medium" style={{ color: stateColor }}>
          {stateLabel}
        </span>
        {modeBadge}
        {liveLabel && (
          <span className="mono text-[11.5px] truncate max-w-[180px]" style={{ color: 'var(--color-text-faint)' }} title={liveLabel}>
            {liveLabel}
          </span>
        )}
        {isRunning ? (
          <button
            type="button"
            onClick={stop}
            disabled={busy || isStopping}
            className="btn btn-ghost !h-6 !px-2 !text-[11.5px] gap-1 ml-1"
            title={demoMode ? 'Stop replay' : 'Stop capture'}
          >
            <Square size={11} strokeWidth={2} />
            Stop
          </button>
        ) : (
          <button
            type="button"
            onClick={start}
            disabled={busy || isStopping}
            className="btn btn-ghost !h-6 !px-2 !text-[11.5px] gap-1 ml-1"
            title={demoMode ? 'Start replaying selected dataset' : 'Start live capture'}
          >
            <Play size={11} strokeWidth={2} />
            {demoMode ? 'Replay' : 'Start'}
          </button>
        )}
      </div>

      {demoMode ? (
        <DatasetPicker
          value={picked}
          onChange={setPicked}
          disabled={isRunning || isStopping}
          open={pickerOpen}
          onOpenChange={setPickerOpen}
        />
      ) : (
        <InterfacePicker
          value={picked}
          onChange={setPicked}
          disabled={isRunning || isStopping}
          compact
          open={pickerOpen}
          onOpenChange={setPickerOpen}
        />
      )}

      {err && (
        <div
          className="absolute left-0 top-[calc(100%+6px)] px-3 py-1.5 rounded-md text-[11.5px] z-30 fade-in-up whitespace-nowrap"
          style={{
            background: 'var(--color-crit-bg)',
            color: 'var(--color-crit-ink)',
            border: '1px solid var(--color-crit-dot)',
            boxShadow: 'var(--sh-md)',
          }}
        >
          {err}
        </div>
      )}
    </div>
  )
}
