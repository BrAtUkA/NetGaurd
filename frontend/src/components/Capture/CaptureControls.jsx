import { useState } from 'react'
import { Play, Square } from 'lucide-react'
import InterfacePicker from './InterfacePicker'
import { api } from '../../lib/api'
import { useStore } from '../../lib/store'

export default function CaptureControls() {
  const captureStatus = useStore((s) => s.captureStatus)
  const fetchCaptureStatus = useStore((s) => s.fetchCaptureStatus)
  const [pickedInterface, setPickedInterface] = useState(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)

  const isRunning = captureStatus?.state === 'running'
  const isStopping = captureStatus?.state === 'stopping'
  const isCrashed = captureStatus?.state === 'crashed'
  const interfaceLocked = captureStatus?.interface || pickedInterface

  async function start() {
    if (!interfaceLocked) {
      setErr('Pick an interface first')
      setTimeout(() => setErr(null), 2500)
      return
    }
    setBusy(true); setErr(null)
    try {
      await api.capture.start(interfaceLocked)
      await fetchCaptureStatus()
    } catch (e) { setErr(String(e.message || e)) }
    finally { setBusy(false) }
  }

  async function stop() {
    setBusy(true); setErr(null)
    try { await api.capture.stop(); await fetchCaptureStatus() }
    catch (e) { setErr(String(e.message || e)) }
    finally { setBusy(false) }
  }

  return (
    <div className="flex items-center gap-3 relative">
      <div className="flex items-center gap-2">
        <div className="relative flex items-center justify-center w-3 h-3">
          {isRunning && (
            <span className="w-2 h-2 rounded-full bg-[var(--color-accent)] pulse-dot" />
          )}
          {!isRunning && !isCrashed && (
            <span className="w-2 h-2 rounded-full bg-[var(--color-text-faint)]" />
          )}
          {isCrashed && (
            <span className="w-2 h-2 rounded-full bg-[var(--color-critical)] pulse-dot" />
          )}
        </div>
        <div className="text-[12px]">
          <span
            className={
              isRunning
                ? 'text-[var(--color-accent-bright)] font-medium'
                : isCrashed
                ? 'text-[var(--color-critical)] font-medium'
                : 'text-[var(--color-text-muted)]'
            }
          >
            {isRunning ? 'Capturing' : isCrashed ? 'Crashed' : isStopping ? 'Stopping' : 'Idle'}
          </span>
          {isRunning && captureStatus?.interface && (
            <>
              <span className="mx-1.5 text-[var(--color-text-faint)]">·</span>
              <span className="text-[var(--color-text-muted)]">{captureStatus.interface}</span>
            </>
          )}
        </div>
      </div>

      <div className="w-px h-5 bg-[var(--color-border)]" />

      <InterfacePicker
        value={interfaceLocked}
        onChange={setPickedInterface}
        disabled={isRunning || isStopping}
      />

      {!isRunning && (
        <button
          type="button"
          className="btn btn-primary"
          onClick={start}
          disabled={busy || isStopping || !interfaceLocked}
        >
          <Play size={12} strokeWidth={2} />
          Start
        </button>
      )}
      {isRunning && (
        <button
          type="button"
          className="btn btn-danger"
          onClick={stop}
          disabled={busy || isStopping}
        >
          <Square size={12} strokeWidth={2} />
          Stop
        </button>
      )}

      {err && (
        <div className="absolute right-0 top-[calc(100%+6px)] bg-[var(--color-bg-elevated-2)] border border-[var(--color-critical)]/40 rounded-md px-3 py-2 text-[12px] text-[var(--color-critical)] z-30 fade-in-up whitespace-nowrap shadow-lg">
          {err}
        </div>
      )}
    </div>
  )
}
