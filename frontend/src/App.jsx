import { useEffect, useMemo, useState } from 'react'
import { Routes, Route, NavLink } from 'react-router-dom'
import { Activity, Search, Layers, Globe } from 'lucide-react'
import LiveMonitor from './pages/LiveMonitor'
import Forensics from './pages/Forensics'
import WorldMap from './pages/WorldMap'
import Models from './pages/Models'
import TopBar from './components/Layout/TopBar'
import ShortcutSheet from './components/Modals/ShortcutSheet'
import IpInfoModal from './components/Modals/IpInfoModal'
import { IpContextMenuProvider } from './components/Context/IpContextMenu'
import { useStore } from './lib/store'
import { useGlobalShortcuts } from './lib/shortcuts'
import { useAlertSocket } from './lib/ws'
import { api } from './lib/api'

// Window over which the Live-monitor nav badge counts alerts. Tracks
// the same definition as the dashboard's "recent" header.
const NAV_ALERT_WINDOW_MS = 5 * 60 * 1000

function NavBadge({ count, tone = 'default' }) {
  if (!count) return null
  // Subtle pill that reads as additional info, not a notification alarm.
  // Critical tone uses a soft tinted background instead of a saturated
  // red so the nav row stays calm even when alerts are firing.
  const palette = tone === 'crit'
    ? { bg: 'var(--color-crit-bg, #fef2f2)', fg: 'var(--color-crit-ink, #b91c1c)' }
    : { bg: 'var(--color-card-2)',           fg: 'var(--color-text-muted)' }
  return (
    <span
      className="mono"
      style={{
        marginLeft: 6,
        minWidth: 18, height: 16,
        padding: '0 5px',
        display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
        fontSize: 10, fontWeight: 600,
        background: palette.bg, color: palette.fg,
        border: '1px solid var(--color-border)',
        borderRadius: 999,
        lineHeight: 1,
        letterSpacing: 0,
      }}
    >
      {count > 99 ? '99+' : count}
    </span>
  )
}

function NavItem({ to, icon: Icon, label, end = false, badge, badgeTone }) {
  return (
    <NavLink to={to} end={end} style={{ textDecoration: 'none' }}>
      {({ isActive }) => (
        <span className="tab" data-active={isActive}>
          <Icon size={15} strokeWidth={1.7} />
          {label}
          <NavBadge count={badge} tone={badgeTone} />
        </span>
      )}
    </NavLink>
  )
}

export default function App() {
  const fetchCaptureStatus = useStore((s) => s.fetchCaptureStatus)
  const fetchBaseline = useStore((s) => s.fetchBaseline)
  const fetchVersion = useStore((s) => s.fetchVersion)
  const version = useStore((s) => s.version)
  const alerts  = useStore((s) => s.alerts)
  const geoCountriesCount = useStore((s) => s.geoCountriesCount)
  const setGeoCountriesCount = useStore((s) => s.setGeoCountriesCount)
  const ipInfoIp  = useStore((s) => s.ipInfoIp)
  const closeIpInfo = useStore((s) => s.closeIpInfo)

  const refreshMs = useStore((s) => s.kpiRefreshMs)
  useEffect(() => {
    fetchVersion()
    fetchCaptureStatus()
    fetchBaseline()
    const id = setInterval(() => {
      fetchCaptureStatus()
      fetchBaseline()
    }, Math.max(1000, refreshMs))
    return () => clearInterval(id)
  }, [fetchCaptureStatus, fetchBaseline, fetchVersion, refreshMs])

  // Poll the geo-distribution rolling window for the World-map badge.
  // 15s cadence is plenty — the badge is a "is there activity?" hint,
  // not a precise gauge. Skipped during initial mount loading.
  useEffect(() => {
    let alive = true
    async function tick() {
      try {
        const r = await api.agg.geoDistribution(300, false)
        if (alive) setGeoCountriesCount((r?.rows || []).length)
      } catch {}
    }
    tick()
    const id = setInterval(tick, 15000)
    return () => { alive = false; clearInterval(id) }
  }, [setGeoCountriesCount])

  // Tick a render every 30s so the alert-window count drifts down
  // even when no new alerts arrive (otherwise the badge would only
  // shrink when something else triggered a render).
  const [, forceTick] = useState(0)
  useEffect(() => {
    const id = setInterval(() => forceTick((x) => x + 1), 30_000)
    return () => clearInterval(id)
  }, [])

  // Alerts in the last NAV_ALERT_WINDOW_MS window. The alerts buffer
  // is small (capped) so a linear scan each render is fine.
  const alertCount = useMemo(() => {
    const cutoff = Date.now() - NAV_ALERT_WINDOW_MS
    let n = 0
    for (const a of alerts) {
      if (a.timestamp_ms && a.timestamp_ms >= cutoff) n++
    }
    return n
  }, [alerts])

  useAlertSocket()
  useGlobalShortcuts()

  return (
    <IpContextMenuProvider>
      <div
        className="h-screen flex flex-col overflow-hidden"
        style={{ background: 'var(--color-bg-page)' }}
      >
        <TopBar />

        <nav
          className="flex items-center gap-7 px-7 border-b"
          style={{ background: 'var(--color-bg)', borderColor: 'var(--color-border)' }}
        >
          <NavItem
            to="/" end icon={Activity} label="Live monitor"
            badge={alertCount}
            badgeTone={alertCount > 0 ? 'crit' : undefined}
          />
          <NavItem to="/forensics" icon={Search} label="Forensics" />
          <NavItem
            to="/map" icon={Globe} label="World map"
            badge={geoCountriesCount}
          />
          <NavItem to="/models" icon={Layers} label="Models" />
          <div
            className="ml-auto flex items-center gap-2.5 text-[11.5px]"
            style={{ color: 'var(--color-text-faint)' }}
          >
            <span>NetGuard</span>
            <span className="w-px h-3" style={{ background: 'var(--color-border-strong)' }} />
            <span className="mono">{version?.version ? `v${version.version}` : 'v0.4.0'}</span>
          </div>
        </nav>

        <main className="flex-1 min-h-0 overflow-hidden">
          <Routes>
            <Route path="/" element={<LiveMonitor />} />
            <Route path="/forensics" element={<Forensics />} />
            <Route path="/forensics/:srcIp" element={<Forensics />} />
            <Route path="/map" element={<WorldMap />} />
            <Route path="/models" element={<Models />} />
          </Routes>
        </main>

        {/* Global modal slots — driven by the store. Any component
            can open these via setSettingsOpen / openIpInfo etc. */}
        <ShortcutSheet />
        {ipInfoIp && <IpInfoModal ip={ipInfoIp} onClose={closeIpInfo} />}
      </div>
    </IpContextMenuProvider>
  )
}
