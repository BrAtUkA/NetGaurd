import { useState } from 'react'
import { Bell, Settings as Cog, Wifi, WifiOff } from 'lucide-react'
import CaptureStatusPill from './CaptureStatusPill'
import SettingsModal from '../Modals/SettingsModal'
import NotificationDropdown from '../Modals/NotificationDropdown'
import { useStore } from '../../lib/store'

function Logo() {
  return (
    <div className="flex items-center gap-2.5">
      <div
        className="w-[30px] h-[30px] rounded-lg flex items-center justify-center"
        style={{
          background: 'linear-gradient(135deg, var(--color-accent), var(--color-accent-bright))',
          boxShadow: '0 4px 10px -2px rgba(53, 95, 220, 0.35)',
        }}
      >
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none">
          <path
            d="M12 2 4 5v6c0 5 3.5 9 8 11 4.5-2 8-6 8-11V5l-8-3Z"
            stroke="white"
            strokeWidth="1.8"
            strokeLinejoin="round"
          />
          <path
            d="M8 12l3 3 5-6"
            stroke="white"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      </div>
      <div className="flex items-baseline gap-2">
        <span
          className="text-[16.5px] font-semibold tracking-[-0.02em]"
          style={{ color: 'var(--color-text)' }}
        >
          NetGuard
        </span>
        <span className="text-[12px]" style={{ color: 'var(--color-text-faint)' }}>
          IDS Console
        </span>
      </div>
    </div>
  )
}

function ThresholdReadout() {
  const baseline = useStore((s) => s.baseline)
  const live = baseline?.live_baseline
  const eng = baseline?.engine_anomaly_threshold

  return (
    <div className="hidden lg:flex flex-col items-end leading-tight gap-[1px]">
      <span className="text-[11px]" style={{ color: 'var(--color-text-faint)' }}>
        Anomaly θ
      </span>
      <span
        className="mono text-[13px] font-semibold tabular-nums"
        style={{ color: 'var(--color-text)' }}
      >
        {Number(eng || 0).toFixed(2)}
        <span className="font-normal ml-1.5" style={{ color: 'var(--color-text-faint)', fontSize: 11.5 }}>
          · {live ? `live · n=${live.n_samples}` : 'lab default'}
        </span>
      </span>
    </div>
  )
}

function StreamPill() {
  const wsState = useStore((s) => s.wsState)
  const connected = wsState === 'open'
  return (
    <span
      className="inline-flex items-center gap-1.5 text-[12px]"
      style={{ color: connected ? 'var(--color-text-muted)' : 'var(--color-text-faint)' }}
    >
      {connected ? <Wifi size={14} strokeWidth={1.7} /> : <WifiOff size={14} strokeWidth={1.7} />}
      <span>Stream {connected ? 'live' : wsState}</span>
    </span>
  )
}

function Avatar() {
  return (
    <div
      className="w-8 h-8 rounded-full flex items-center justify-center text-white font-semibold text-[12px] tracking-[0.02em]"
      style={{ background: 'linear-gradient(135deg, #FFC2A0, #E0823A)' }}
      title="Operator"
    >
      SK
    </div>
  )
}

export default function TopBar() {
  // Settings state lives in the store so the `g s` shortcut + the
  // cog button drive the same flag. Notification dropdown stays
  // local because nothing else opens it.
  const settingsOpen    = useStore((s) => s.settingsOpen)
  const setSettingsOpen = useStore((s) => s.setSettingsOpen)
  const [notifOpen, setNotifOpen] = useState(false)
  const alerts = useStore((s) => s.alerts)
  const unreadCount = alerts.filter((a) => a._new || a._unread !== false).length

  return (
    <header
      className="flex items-center justify-between gap-6 h-16 px-7 border-b"
      style={{ background: 'var(--color-bg)', borderColor: 'var(--color-border)' }}
    >
      <div className="flex items-center gap-4">
        <Logo />
        <CaptureStatusPill />
      </div>

      <div className="flex items-center gap-3">
        <ThresholdReadout />
        <span className="w-px h-[22px]" style={{ background: 'var(--color-border)' }} />
        <StreamPill />

        <button
          data-notif-trigger
          className="btn btn-ghost relative !w-9 !p-0"
          aria-label="alerts"
          onClick={() => { setNotifOpen((v) => !v); setSettingsOpen(false) }}
        >
          <Bell size={16} strokeWidth={1.7} />
          {unreadCount > 0 && (
            <span
              className="absolute top-[8px] right-[8px] w-[6px] h-[6px] rounded-full"
              style={{ background: 'var(--color-crit-dot)', boxShadow: '0 0 0 2px var(--color-bg)' }}
            />
          )}
        </button>

        <button
          className="btn btn-ghost !w-9 !p-0"
          aria-label="settings"
          onClick={() => setSettingsOpen(true)}
        >
          <Cog size={16} strokeWidth={1.7} />
        </button>

        <Avatar />
      </div>

      <NotificationDropdown open={notifOpen} onClose={() => setNotifOpen(false)} />
      <SettingsModal open={settingsOpen} onClose={() => setSettingsOpen(false)} />
    </header>
  )
}
