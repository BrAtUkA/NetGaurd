import { useEffect, useMemo, useState } from 'react'
import { useStore } from '../../lib/store'
import { fmtRelative } from '../../lib/format'

export default function NotificationDropdown({ open, onClose }) {
  const alerts = useStore((s) => s.alerts)
  const setSelectedAlertId = useStore((s) => s.setSelectedAlertId)
  const [tab, setTab] = useState('all')

  useEffect(() => {
    if (!open) return
    function onClick(e) {
      if (!e.target.closest('.notif-panel') && !e.target.closest('[data-notif-trigger]')) {
        onClose()
      }
    }
    function onKey(e) { if (e.key === 'Escape') onClose() }
    window.addEventListener('mousedown', onClick)
    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('mousedown', onClick)
      window.removeEventListener('keydown', onKey)
    }
  }, [open, onClose])

  const items = useMemo(() => {
    const real = alerts.slice(0, 12).map((a) => ({
      id: a._id,
      sev: a.severity || 'LOW',
      title: `${a.category} from ${a.src_ip}`,
      body: a.decision_signal
        ? `${a.decision_signal} · ${a.src_ip}:${a.src_port} → ${a.dst_ip}:${a.dst_port}`
        : `${a.src_ip}:${a.src_port} → ${a.dst_ip}:${a.dst_port}`,
      time: fmtRelative(a.timestamp_ms) || '',
      unread: !!a._new,
    }))
    if (tab === 'unread') return real.filter((n) => n.unread)
    return real
  }, [alerts, tab])

  const unreadCount = alerts.filter((a) => a._new).length

  if (!open) return null

  return (
    <div className="notif-panel">
      <div className="notif-hd">
        <div className="flex items-center gap-2">
          <span className="text-[14px] font-semibold" style={{ color: 'var(--color-text)' }}>
            Notifications
          </span>
          {unreadCount > 0 && (
            <span
              className="text-[11px] font-semibold text-white rounded-full px-[7px] py-[1px]"
              style={{ background: 'var(--color-accent)' }}
            >
              {unreadCount}
            </span>
          )}
        </div>
        <button className="btn btn-ghost !h-7 !px-2 !text-[11.5px]">Mark all read</button>
      </div>

      <div className="notif-tabs">
        <button className="notif-tab" data-active={tab === 'all'}    onClick={() => setTab('all')}>All</button>
        <button className="notif-tab" data-active={tab === 'unread'} onClick={() => setTab('unread')}>
          Unread {unreadCount > 0 && (
            <span className="text-[10.5px] opacity-60">· {unreadCount}</span>
          )}
        </button>
        <button className="notif-tab" data-active={tab === 'mentions'} onClick={() => setTab('mentions')}>Mentions</button>
      </div>

      <div className="notif-list">
        {items.length === 0 ? (
          <div
            className="py-10 px-4 text-center text-[12.5px]"
            style={{ color: 'var(--color-text-faint)' }}
          >
            You're all caught up.
          </div>
        ) : items.map((n) => (
          <div
            key={n.id}
            className="notif-item"
            data-sev={n.sev}
            onClick={() => { setSelectedAlertId(n.id); onClose() }}
          >
            <span
              className="sev-badge"
              style={{ width: 22, height: 22, borderRadius: 6, padding: 0, justifyContent: 'center' }}
            >
              <span className="dot" style={{ width: 7, height: 7 }} />
            </span>
            <div style={{ minWidth: 0 }}>
              <div
                className="text-[13px] font-medium mb-0.5"
                style={{ color: 'var(--color-text)', letterSpacing: '-0.005em' }}
              >
                {n.title}
              </div>
              <div
                className="text-[12px] leading-[1.4] mono mb-1 truncate"
                style={{ color: 'var(--color-text-muted)' }}
              >
                {n.body}
              </div>
              <div className="text-[11px]" style={{ color: 'var(--color-text-faint)' }}>
                {n.time}
              </div>
            </div>
            {n.unread && <span className="notif-unread-dot" />}
          </div>
        ))}
      </div>

      <div className="notif-foot">View all alerts</div>
    </div>
  )
}
