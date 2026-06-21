import { useEffect, useState } from 'react'
import { X } from 'lucide-react'
import { useStore } from '../../lib/store'

const SECTIONS = [
  { group: 'Personalization', items: [
    { id: 'appearance', label: 'Appearance' },
    { id: 'display',    label: 'Display' },
  ]},
  { group: 'Workspace', items: [
    { id: 'detection',  label: 'Detection' },
    { id: 'capture',    label: 'Capture & sensors' },
  ]},
  { group: 'Reference', items: [
    { id: 'controls',   label: 'Controls' },
  ]},
]

const ACCENT_SWATCHES = [
  { id: 'indigo', color: 'oklch(0.66 0.14 255)' },
  { id: 'teal',   color: 'oklch(0.70 0.11 200)' },
  { id: 'violet', color: 'oklch(0.66 0.14 295)' },
  { id: 'rose',   color: 'oklch(0.70 0.14 15)'  },
]

export default function SettingsModal({ open, onClose }) {
  const [section, setSection] = useState('appearance')
  const theme  = useStore((s) => s.theme)
  const accent = useStore((s) => s.accent)
  const setTheme  = useStore((s) => s.setTheme)
  const setAccent = useStore((s) => s.setAccent)

  useEffect(() => {
    if (!open) return
    function onKey(e) { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-window" onClick={(e) => e.stopPropagation()}>
        <aside className="modal-side">
          {SECTIONS.map((g) => (
            <div key={g.group}>
              <div className="modal-side-section">{g.group}</div>
              {g.items.map((it) => (
                <button
                  key={it.id}
                  className="modal-side-item"
                  data-active={section === it.id}
                  onClick={() => setSection(it.id)}
                >
                  {it.label}
                </button>
              ))}
            </div>
          ))}
          <div style={{ flex: 1 }} />
          <div
            className="modal-side-section"
            style={{ paddingTop: 6, opacity: 0.7 }}
          >
            NetGuard · v0.4.0
          </div>
        </aside>

        <main className="modal-main">
          <button className="modal-close" onClick={onClose} aria-label="close">
            <X size={15} strokeWidth={1.8} />
          </button>

          {section === 'appearance' && (
            <AppearancePane theme={theme} accent={accent} setTheme={setTheme} setAccent={setAccent} />
          )}
          {section === 'display'   && <DisplayPane />}
          {section === 'detection' && <DetectionPane />}
          {section === 'capture'   && <CapturePane />}
          {section === 'controls'  && <ControlsPane />}
        </main>
      </div>
    </div>
  )
}


// ─────────────────────────────────────────────────────────────────────
// Appearance — theme + accent (visual identity ONLY)
// ─────────────────────────────────────────────────────────────────────

function AppearancePane({ theme, accent, setTheme, setAccent }) {
  const tiles = [
    { id: 'light', label: 'Light', bg: '#F2F2EF', card: '#FFFFFF' },
    { id: 'dark',  label: 'Dark',  bg: '#0F1115', card: '#1B1E24' },
  ]
  return (
    <>
      <h1 className="settings-h1">Appearance</h1>
      <p className="settings-sub">Visual identity. Theme + accent are applied instantly and persist across sessions.</p>

      <h3 className="settings-h3">Theme</h3>
      <div className="theme-tiles">
        {tiles.map((t) => (
          <button
            key={t.id}
            className="theme-tile"
            data-active={theme === t.id}
            onClick={() => setTheme(t.id)}
          >
            <div className="theme-tile-preview" style={{ background: t.bg }}>
              <div style={{ width: 14, background: t.card, borderRadius: 3, opacity: 0.9 }} />
              <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 3, padding: 4 }}>
                <div style={{ height: 5, width: '60%', background: t.card, borderRadius: 3, opacity: 0.9 }} />
                <div style={{ height: 5, width: '85%', background: t.card, borderRadius: 3, opacity: 0.6 }} />
                <div style={{ height: 5, width: '40%', background: t.card, borderRadius: 3, opacity: 0.6 }} />
              </div>
            </div>
            <div className="theme-tile-label">
              {t.label}
              <span className="theme-tile-check">✓</span>
            </div>
          </button>
        ))}
      </div>

      <h3 className="settings-h3">Accent color</h3>
      <div className="accent-row">
        {ACCENT_SWATCHES.map((a) => (
          <button
            key={a.id}
            className="accent-swatch"
            data-active={accent === a.id}
            style={{ background: a.color }}
            onClick={() => setAccent(a.id)}
            aria-label={a.id}
            title={a.id}
          />
        ))}
      </div>
    </>
  )
}


// ─────────────────────────────────────────────────────────────────────
// Display — density / visibility / formatting (all wired)
// ─────────────────────────────────────────────────────────────────────

function DisplayPane() {
  const compactDensity  = useStore((s) => s.compactDensity)
  const showMitre       = useStore((s) => s.showMitre)
  const reduceMotion    = useStore((s) => s.reduceMotion)
  const timeFormat      = useStore((s) => s.timeFormat)
  const numberGrouping  = useStore((s) => s.numberGrouping)
  const defaultFeedView = useStore((s) => s.defaultFeedView)
  const kpiRefreshMs    = useStore((s) => s.kpiRefreshMs)
  const setCompactDensity  = useStore((s) => s.setCompactDensity)
  const setShowMitre       = useStore((s) => s.setShowMitre)
  const setReduceMotion    = useStore((s) => s.setReduceMotion)
  const setTimeFormat      = useStore((s) => s.setTimeFormat)
  const setNumberGrouping  = useStore((s) => s.setNumberGrouping)
  const setDefaultFeedView = useStore((s) => s.setDefaultFeedView)
  const setKpiRefreshMs    = useStore((s) => s.setKpiRefreshMs)

  return (
    <>
      <h1 className="settings-h1">Display</h1>
      <p className="settings-sub">How information is laid out, formatted, and animated. Every setting here is wired and applies instantly.</p>

      <h3 className="settings-h3">Density</h3>
      <Row
        label="Compact density"
        help="Reduces row padding in the alert feed, forensic timeline, and table views. Fits ~40% more rows on screen at the cost of a tighter visual rhythm."
      >
        <StoreToggle value={compactDensity} onChange={setCompactDensity} />
      </Row>

      <h3 className="settings-h3">Information</h3>
      <Row
        label="Show MITRE ATT&CK tags"
        help="Render the technique ID (e.g. T1498) next to each alert row + on the AlertDetail card. Useful for the cyber-security narrative; turn off if the dashboard feels cluttered."
      >
        <StoreToggle value={showMitre} onChange={setShowMitre} />
      </Row>
      <Row
        label="Time format"
        help="How timestamps are rendered throughout the UI. 24-hour format (14:32:08) is the operations-room default; 12-hour (2:32:08 PM) is more familiar for general audiences."
      >
        <Choice
          value={timeFormat}
          options={[
            { v: '24', label: '24-hour' },
            { v: '12', label: '12-hour' },
          ]}
          onChange={setTimeFormat}
        />
      </Row>
      <Row
        label="Number grouping"
        help="How large numbers are spaced. Commas (1,234,567) are typical for English; thin spaces (1 234 567) are the SI standard and feel more scientific."
      >
        <Choice
          value={numberGrouping}
          options={[
            { v: 'comma',     label: '1,234' },
            { v: 'thinspace', label: '1 234' },
          ]}
          onChange={setNumberGrouping}
        />
      </Row>

      <h3 className="settings-h3">Behaviour</h3>
      <Row
        label="Reduce motion"
        help="Disables the live-status pulse, fade-in animations, and chart-update transitions. Helpful for screen recordings, motion-sensitive users, and lower-power systems."
      >
        <StoreToggle value={reduceMotion} onChange={setReduceMotion} />
      </Row>
      <Row
        label="Default feed view"
        help="What the Live feed shows when you first land on the dashboard. 'Alerts' is the standard operator view; 'All' shows every flow; 'Benign' is useful for spot-checking that normal traffic isn't being misclassified."
      >
        <Choice
          value={defaultFeedView}
          options={[
            { v: 'alerts', label: 'Alerts' },
            { v: 'all',    label: 'All' },
            { v: 'benign', label: 'Benign' },
          ]}
          onChange={setDefaultFeedView}
        />
      </Row>
      <Row
        label="KPI refresh interval"
        help="How often the top metrics strip and analytics charts re-query the backend. Faster = more responsive but more network/DB load. 2s is balanced; 5s is gentler on slow systems."
      >
        <Choice
          value={String(kpiRefreshMs)}
          options={[
            { v: '1000', label: '1 s' },
            { v: '2000', label: '2 s' },
            { v: '5000', label: '5 s' },
            { v: '10000', label: '10 s' },
          ]}
          onChange={(v) => setKpiRefreshMs(Number(v))}
        />
      </Row>

      <h3 className="settings-h3">Home location (world map)</h3>
      <HomeLocationRow />
    </>
  )
}

// One row to set the lat/lon used by the World Map view as your
// "home" pin. LAN-only flows (Kali → host) get plotted here.
function HomeLocationRow() {
  const homeLat = useStore((s) => s.homeLat)
  const homeLon = useStore((s) => s.homeLon)
  const homeLabel = useStore((s) => s.homeLabel)
  const setHomeLocation = useStore((s) => s.setHomeLocation)
  const detectHomeLocation = useStore((s) => s.detectHomeLocation)
  const [lat, setLat] = useState(String(homeLat))
  const [lon, setLon] = useState(String(homeLon))
  const [label, setLabel] = useState(String(homeLabel))
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState(null)

  useEffect(() => { setLat(String(homeLat));   setLon(String(homeLon));   setLabel(String(homeLabel)) },
            [homeLat, homeLon, homeLabel])

  async function detect() {
    setBusy(true); setMsg(null)
    const r = await detectHomeLocation()
    setBusy(false)
    if (r.ok) {
      setMsg(`Set to ${r.label}`)
    } else {
      setMsg(`Detect failed: ${r.error}`)
    }
  }

  function save() {
    const ok = setHomeLocation(lat, lon, label)
    setMsg(ok ? 'Saved' : 'Invalid coordinates')
  }

  return (
    <div className="settings-row" style={{ alignItems: 'flex-start' }}>
      <div style={{ flex: 1 }}>
        <div className="settings-row-label">Your home / office location</div>
        <div
          className="text-[11.5px] leading-[1.5] mt-0.5 max-w-prose"
          style={{ color: 'var(--color-text-muted)' }}
        >
          The world map plots remote endpoints at their real geographic
          location. Private-IP flows (Kali → host, LAN devices) have no
          public geo, so they're pinned here instead. Pick "Detect" for
          a one-shot lookup, or enter coordinates manually.
        </div>
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8, minWidth: 280 }}>
        <div style={{ display: 'flex', gap: 6 }}>
          <input
            value={lat}
            onChange={(e) => setLat(e.target.value)}
            placeholder="Latitude"
            className="mono text-[12px] px-2.5 py-1.5 rounded-md"
            style={{ flex: 1, background: 'var(--color-card-2)', border: '1px solid var(--color-border)', color: 'var(--color-text)', outline: 'none' }}
          />
          <input
            value={lon}
            onChange={(e) => setLon(e.target.value)}
            placeholder="Longitude"
            className="mono text-[12px] px-2.5 py-1.5 rounded-md"
            style={{ flex: 1, background: 'var(--color-card-2)', border: '1px solid var(--color-border)', color: 'var(--color-text)', outline: 'none' }}
          />
        </div>
        <input
          value={label}
          onChange={(e) => setLabel(e.target.value)}
          placeholder="Label (e.g. Karachi)"
          className="text-[12px] px-2.5 py-1.5 rounded-md"
          style={{ background: 'var(--color-card-2)', border: '1px solid var(--color-border)', color: 'var(--color-text)', outline: 'none' }}
        />
        <div style={{ display: 'flex', gap: 6 }}>
          <button
            type="button"
            onClick={detect}
            disabled={busy}
            className="btn"
            style={{ height: 30, padding: '0 10px', fontSize: 12, flex: 1 }}
            title="Hit ipapi.co once to estimate your approximate location from your public IP"
          >
            {busy ? 'Detecting…' : 'Detect'}
          </button>
          <button
            type="button"
            onClick={save}
            className="btn btn-primary"
            style={{ height: 30, padding: '0 10px', fontSize: 12, flex: 1 }}
          >
            Save
          </button>
        </div>
        {msg && (
          <div className="text-[10.5px] mono" style={{ color: 'var(--color-text-faint)' }}>
            {msg}
          </div>
        )}
      </div>
    </div>
  )
}


// ─────────────────────────────────────────────────────────────────────
// Detection — demo mode, model track, alert sound
// ─────────────────────────────────────────────────────────────────────

function DetectionPane() {
  const demoMode       = useStore((s) => s.demoMode)
  const modelTrack     = useStore((s) => s.modelTrack)
  const replaySpeed    = useStore((s) => s.replaySpeed)
  const alertSound     = useStore((s) => s.alertSound)
  const setDemoMode    = useStore((s) => s.setDemoMode)
  const setModelTrack  = useStore((s) => s.setModelTrack)
  const setReplaySpeed = useStore((s) => s.setReplaySpeed)
  const setAlertSound  = useStore((s) => s.setAlertSound)
  const availableTracks    = useStore((s) => s.availableTracks)
  const autoResolvedTrack  = useStore((s) => s.autoResolvedTrack)
  const fetchReplayMeta    = useStore((s) => s.fetchReplayMeta)

  useEffect(() => { fetchReplayMeta() }, [fetchReplayMeta])

  return (
    <>
      <h1 className="settings-h1">Detection</h1>
      <p className="settings-sub">What runs the detection and how alerts surface. Most operators stay on Auto + live capture; the knobs here are for demos and model experiments.</p>

      <h3 className="settings-h3">Demo mode</h3>
      <Row
        label="Replay-based demo mode"
        help="When ON, the Start button replays pre-recorded CIC-IDS data through the live engine instead of capturing on a NIC. Perfect for viva / presentations where running a real attack isn't practical. The flows and alerts you see are real model output on real attack data — only the wire-to-model path is simulated."
      >
        <StoreToggle value={demoMode} onChange={setDemoMode} />
      </Row>
      <Row
        label="Replay speed"
        help="Flows-per-second pace when replaying. 2 fps is easy to follow visually for a presentation; 8 fps feels like live traffic; 30 fps fills the dashboard in seconds for stress testing."
      >
        <Choice
          value={String(replaySpeed)}
          options={[
            { v: '2',  label: '2 fps' },
            { v: '5',  label: '5 fps' },
            { v: '8',  label: '8 fps' },
            { v: '15', label: '15 fps' },
            { v: '30', label: '30 fps' },
          ]}
          onChange={(v) => setReplaySpeed(Number(v))}
        />
      </Row>

      <h3 className="settings-h3">Model</h3>
      <Row
        label="Active detection model"
        help="Which trained model NetGuard loads. Track C is the lab-baseline (CICIDS2017+2018 only). Track D adds 124k home-network benign flows + 10 contextual features. 'Auto' picks the highest-numbered track that passed validation gates."
      >
        <select
          className="btn"
          style={{ height: 32, padding: '0 12px', minWidth: 200 }}
          value={modelTrack}
          onChange={(e) => setModelTrack(e.target.value)}
        >
          <option value="auto">
            Auto ({autoResolvedTrack ? `Track ${autoResolvedTrack.toUpperCase()}` : 'detecting…'})
          </option>
          {availableTracks.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
              {t.validation_passed === false ? ' ⚠' : ''}
              {t.validation_passed === true ? ' ✓' : ''}
            </option>
          ))}
        </select>
      </Row>
      <Row
        label="Model status"
        help="Tracks marked ⚠ have failed validation gates during training and will likely produce lower-quality detections. Use them only for comparison or research. ✓ tracks have passed all V1-V8 gates."
      >
        <span className="mono text-[11.5px]" style={{ color: 'var(--color-text-muted)' }}>
          {availableTracks.length} tracks on disk
        </span>
      </Row>

      <h3 className="settings-h3">Alert handling</h3>
      <Row
        label="Alert sound"
        help="Optional audio cue when a new alert arrives. Soft is a single subtle beep; loud uses a sharper tone and plays once per alert (no repeats within 2 seconds). The sound only plays for alerts that match your active feed filters."
      >
        <Choice
          value={alertSound}
          options={[
            { v: 'off',  label: 'Off' },
            { v: 'soft', label: 'Soft beep' },
            { v: 'loud', label: 'Sharp beep' },
          ]}
          onChange={setAlertSound}
        />
      </Row>
    </>
  )
}


// ─────────────────────────────────────────────────────────────────────
// Capture & sensors — diagnostic-only, read from live state
// ─────────────────────────────────────────────────────────────────────

function CapturePane() {
  const captureStatus = useStore((s) => s.captureStatus)
  const baseline = useStore((s) => s.baseline)
  const version = useStore((s) => s.version)
  return (
    <>
      <h1 className="settings-h1">Capture & sensors</h1>
      <p className="settings-sub">Live state of the capture subsystem. These values are read-only diagnostics — start/stop is controlled from the top-bar capture pill.</p>

      <h3 className="settings-h3">Capture pipeline</h3>
      <Row
        label="Capture state"
        help="Live state from the capture subprocess. 'Idle' means no live or replay capture is currently running."
      >
        <span
          className="text-[12.5px] font-medium px-2.5 py-1 rounded-full"
          style={{
            background: captureStatus?.state === 'running' ? 'var(--color-low-bg)' : 'var(--color-card-2)',
            color: captureStatus?.state === 'running' ? 'var(--color-low-ink)'  : 'var(--color-text-muted)',
          }}
        >
          {captureStatus?.state || 'unknown'}
        </span>
      </Row>
      <Row
        label="Interface / dataset"
        help="What's being monitored. For live capture, the network interface name. For demo replay, the dataset id (prefixed with `replay:`)."
      >
        <span className="mono text-[12.5px]" style={{ color: 'var(--color-text-muted)' }}>
          {captureStatus?.interface || '—'}
        </span>
      </Row>
      <Row
        label="Flows seen this session"
        help="Number of flows that have arrived since the current capture or replay session started. Resets when the session ends."
      >
        <span className="mono text-[12.5px]" style={{ color: 'var(--color-text)' }}>
          {captureStatus?.flows_seen ?? 0}
        </span>
      </Row>
      <Row
        label="Alerts emitted this session"
        help="Total alerts produced by all three detection layers (per-flow ML, K-Means anomaly, behavioral aggregator) since the session started."
      >
        <span className="mono text-[12.5px]" style={{ color: 'var(--color-text)' }}>
          {captureStatus?.alerts_emitted ?? 0}
        </span>
      </Row>

      <h3 className="settings-h3">Engine</h3>
      <Row
        label="NFStream idle timeout"
        help="Seconds of inactivity before NFStream emits a flow record. Lower values mean faster alert latency but more bookkeeping; 10s is the default tuned for residential traffic."
      >
        <span className="mono text-[12.5px]" style={{ color: 'var(--color-text-muted)' }}>10 s</span>
      </Row>
      <Row
        label="Subprocess isolation"
        help="NFStream runs in a separate Python process so a capture-side crash (libpcap quirk, NPF reset) doesn't take down the API. Always on in production."
      >
        <span
          className="text-[11.5px] px-2 py-0.5 rounded-full mono"
          style={{ background: 'var(--color-low-bg)', color: 'var(--color-low-ink)' }}
        >
          enabled
        </span>
      </Row>
      <Row
        label="Adaptive K-Means baseline"
        help="Every 5 minutes, NetGuard recomputes the K-Means anomaly threshold from observed local benign traffic. Closes the cross-distribution gap so the anomaly detector self-tunes to your network."
      >
        {baseline?.live_baseline ? (
          <span className="mono text-[11.5px]" style={{ color: 'var(--color-text-muted)' }}>
            live · n={baseline.live_baseline.n_samples}
          </span>
        ) : (
          <span className="mono text-[11.5px]" style={{ color: 'var(--color-text-faint)' }}>
            lab default
          </span>
        )}
      </Row>
      <Row
        label="API version"
        help="The FastAPI build currently serving the dashboard."
      >
        <span className="mono text-[11.5px]" style={{ color: 'var(--color-text-muted)' }}>
          {version?.version || '—'}
        </span>
      </Row>
    </>
  )
}


// ─────────────────────────────────────────────────────────────────────
// Controls — keyboard + mouse reference (mirrors the ShortcutSheet
// triggered by `?`). Read-only; rebinding is intentionally out of scope.
// ─────────────────────────────────────────────────────────────────────

const CONTROLS = [
  { group: 'Navigation', items: [
    { keys: ['g', 'a'],   label: 'Jump to Live monitor' },
    { keys: ['g', 'f'],   label: 'Jump to Forensics' },
    { keys: ['g', 'm'],   label: 'Jump to World map' },
    { keys: ['g', 's'],   label: 'Open Settings' },
  ]},
  { group: 'Search & help', items: [
    { keys: ['/'],        label: 'Focus the search box on the current page' },
    { keys: ['?'],        label: 'Open the keyboard reference card' },
    { keys: ['Esc'],      label: 'Close modal · cancel' },
  ]},
  { group: 'Alert feed', items: [
    { keys: ['Click'],    label: 'Open alert detail · select row' },
    { keys: ['Enter'],    label: 'Open the focused flow row' },
  ]},
  { group: 'World map', items: [
    { keys: ['Drag'],     label: 'Pan around the map' },
    { keys: ['Scroll'],   label: 'Zoom in and out' },
    { keys: ['Click arc'],  label: 'Open the remote endpoint in Forensics' },
    { keys: ['Click country'], label: 'Filter the sidebar to that country' },
  ]},
  { group: 'IP context (right-click any IP)', items: [
    { keys: ['Right-click'], label: 'Show actions for the IP under cursor' },
    { keys: ['Esc'],         label: 'Dismiss the context menu' },
  ]},
]

function ControlsPane() {
  return (
    <>
      <h1 className="settings-h1">Controls</h1>
      <p className="settings-sub">
        Every keyboard shortcut and mouse interaction NetGuard recognises.
        Pressing <Kbd inline>?</Kbd> from anywhere opens a quick-reference
        card with the most common ones.
      </p>

      {CONTROLS.map((g) => (
        <div key={g.group} style={{ marginTop: 14 }}>
          <h3 className="settings-h3">{g.group}</h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {g.items.map((row) => (
              <div
                key={row.keys.join('+') + row.label}
                style={{
                  display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                  gap: 16,
                  padding: '8px 12px',
                  borderRadius: 8,
                  background: 'var(--color-card-2)',
                  border: '1px solid var(--color-border)',
                }}
              >
                <span style={{ fontSize: 12.5, color: 'var(--color-text)' }}>{row.label}</span>
                <span style={{ display: 'inline-flex', gap: 4, flexShrink: 0 }}>
                  {row.keys.map((k, idx) => <Kbd key={`${k}-${idx}`}>{k}</Kbd>)}
                </span>
              </div>
            ))}
          </div>
        </div>
      ))}

      <p
        className="text-[11px] mt-6"
        style={{ color: 'var(--color-text-faint)' }}
      >
        Shortcuts pause while you're typing in an input or textarea, so
        normal text entry never triggers navigation. Rebinding is not yet
        supported.
      </p>
    </>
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
        height:   inline ? 17 : 22,
        padding: '0 6px',
        margin: inline ? '0 2px' : 0,
        fontSize: inline ? 10.5 : 11,
        fontWeight: 600,
        color: 'var(--color-text)',
        background: 'var(--color-card)',
        border: '1px solid var(--color-border-strong)',
        borderRadius: 4,
        boxShadow: 'inset 0 -1px 0 var(--color-border)',
      }}
    >
      {children}
    </span>
  )
}

// ─────────────────────────────────────────────────────────────────────
// Reusable bits
// ─────────────────────────────────────────────────────────────────────

function Row({ label, help, children }) {
  return (
    <div className="settings-row">
      <div>
        <p className="settings-row-label">{label}</p>
        {help && <p className="settings-row-help">{help}</p>}
      </div>
      <div>{children}</div>
    </div>
  )
}


function StoreToggle({ value, onChange }) {
  return (
    <button
      className="toggle"
      data-on={!!value}
      onClick={() => onChange(!value)}
      aria-pressed={!!value}
    />
  )
}


function Choice({ value, options, onChange }) {
  return (
    <div
      className="inline-flex rounded-full p-[2px] gap-[2px]"
      style={{ background: 'var(--color-card-2)', border: '1px solid var(--color-border)' }}
    >
      {options.map((o) => {
        const active = value === o.v
        return (
          <button
            key={o.v}
            onClick={() => onChange(o.v)}
            className="h-7 px-3 text-[11.5px] font-medium rounded-full"
            style={{
              background: active ? 'var(--color-card)' : 'transparent',
              color: active ? 'var(--color-text)' : 'var(--color-text-muted)',
              boxShadow: active ? 'var(--sh-xs)' : 'none',
              border: 'none',
              cursor: 'pointer',
              minWidth: 56,
            }}
          >
            {o.label}
          </button>
        )
      })}
    </div>
  )
}
