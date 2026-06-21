// Global app state — alerts buffer + filters + capture status + meta.
// Zustand: minimal, no boilerplate, plays well with WebSocket pushes.

import { create } from 'zustand'
import { api } from './api'
import { setFormatPrefs } from './format'

// Cap the in-memory alert buffer so a long demo session doesn't grow
// without bound. The dashboard renders the most recent 200; the rest
// stay queryable through /api/alerts/* endpoints if needed.
const ALERT_BUFFER_CAP = 250

// localStorage-persisted preferences
const PREF_KEYS = {
  demoMode:         'ng-pref-demo-mode',
  modelTrack:       'ng-pref-model-track',
  replaySpeed:      'ng-pref-replay-speed',
  showMitre:        'ng-pref-show-mitre',
  compactDensity:   'ng-pref-compact-density',
  reduceMotion:     'ng-pref-reduce-motion',
  timeFormat:       'ng-pref-time-format',
  numberGrouping:   'ng-pref-number-grouping',
  defaultFeedView:  'ng-pref-default-feed-view',
  kpiRefreshMs:     'ng-pref-kpi-refresh-ms',
  alertSound:       'ng-pref-alert-sound',
  homeLat:          'ng-pref-home-lat',
  homeLon:          'ng-pref-home-lon',
  homeLabel:        'ng-pref-home-label',
}
function readPref(key, fallback) {
  try {
    const v = localStorage.getItem(key)
    if (v === null) return fallback
    if (v === 'true') return true
    if (v === 'false') return false
    const n = Number(v)
    if (!Number.isNaN(n) && /^-?\d+(\.\d+)?$/.test(v)) return n
    return v
  } catch { return fallback }
}
function writePref(key, value) {
  try { localStorage.setItem(key, String(value)) } catch {}
}

const ACCENTS_LIGHT = {
  indigo: { a: 'oklch(0.58 0.13 255)', b: 'oklch(0.66 0.14 255)', s: 'oklch(0.95 0.03 255)', i: 'oklch(0.40 0.13 255)' },
  teal:   { a: 'oklch(0.62 0.10 200)', b: 'oklch(0.70 0.11 200)', s: 'oklch(0.95 0.03 200)', i: 'oklch(0.42 0.10 200)' },
  violet: { a: 'oklch(0.58 0.13 295)', b: 'oklch(0.66 0.14 295)', s: 'oklch(0.95 0.03 295)', i: 'oklch(0.40 0.13 295)' },
  rose:   { a: 'oklch(0.62 0.13 15)',  b: 'oklch(0.70 0.14 15)',  s: 'oklch(0.95 0.03 15)',  i: 'oklch(0.42 0.13 15)' },
}
const ACCENTS_DARK = {
  indigo: { a: 'oklch(0.74 0.13 255)', b: 'oklch(0.82 0.14 255)', s: 'oklch(0.32 0.07 255 / 0.55)', i: 'oklch(0.84 0.13 255)' },
  teal:   { a: 'oklch(0.78 0.10 200)', b: 'oklch(0.84 0.11 200)', s: 'oklch(0.34 0.05 200 / 0.55)', i: 'oklch(0.86 0.10 200)' },
  violet: { a: 'oklch(0.74 0.13 295)', b: 'oklch(0.82 0.14 295)', s: 'oklch(0.32 0.07 295 / 0.55)', i: 'oklch(0.84 0.13 295)' },
  rose:   { a: 'oklch(0.78 0.13 15)',  b: 'oklch(0.84 0.14 15)',  s: 'oklch(0.34 0.07 15 / 0.55)',  i: 'oklch(0.86 0.13 15)' },
}

function applyAccent(name, theme) {
  const map = theme === 'dark' ? ACCENTS_DARK : ACCENTS_LIGHT
  const p = map[name] || map.indigo
  const r = document.documentElement.style
  r.setProperty('--color-accent', p.a)
  r.setProperty('--color-accent-bright', p.b)
  r.setProperty('--color-accent-soft', p.s)
  r.setProperty('--color-accent-ink', p.i)
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme
}

function _applyDisplayPrefs(prefs) {
  // Apply density / motion to the document element so CSS rules can react.
  const r = document.documentElement
  if ("compactDensity" in prefs) {
    r.dataset.density = prefs.compactDensity ? "compact" : "normal"
  }
  if ("reduceMotion" in prefs) {
    r.dataset.motion = prefs.reduceMotion ? "reduced" : "full"
  }
}

// One-shot WebAudio beep, no library dependency. Returns the beep function.
function _makeBeeper() {
  let ctx = null
  let lastPlayed = 0
  return function beep(mode) {
    if (mode === 'off') return
    const now = Date.now()
    // Rate-limit so a burst of alerts doesn't become noise spam
    if (now - lastPlayed < 2000) return
    lastPlayed = now
    try {
      ctx = ctx || new (window.AudioContext || window.webkitAudioContext)()
      const osc = ctx.createOscillator()
      const gain = ctx.createGain()
      osc.connect(gain); gain.connect(ctx.destination)
      const isLoud = mode === 'loud'
      osc.frequency.value = isLoud ? 880 : 660
      osc.type = isLoud ? 'square' : 'sine'
      gain.gain.value = 0
      gain.gain.linearRampToValueAtTime(isLoud ? 0.15 : 0.06, ctx.currentTime + 0.01)
      gain.gain.linearRampToValueAtTime(0, ctx.currentTime + (isLoud ? 0.18 : 0.12))
      osc.start()
      osc.stop(ctx.currentTime + (isLoud ? 0.20 : 0.14))
    } catch {}
  }
}
const _beep = _makeBeeper()

const initialTheme  = (() => {
  try { const v = localStorage.getItem('ng-theme');  return v === 'light' ? 'light' : 'dark' } catch { return 'dark' }
})()
const initialAccent = (() => {
  try { const v = localStorage.getItem('ng-accent'); return ['indigo','teal','violet','rose'].includes(v) ? v : 'indigo' } catch { return 'indigo' }
})()

const initialDisplay = {
  compactDensity: readPref(PREF_KEYS.compactDensity, false),
  reduceMotion:   readPref(PREF_KEYS.reduceMotion, false),
}

const initialFormat = {
  timeFormat:     readPref(PREF_KEYS.timeFormat, '24'),
  numberGrouping: readPref(PREF_KEYS.numberGrouping, 'comma'),
}

// Apply once so we don't depend on React mount timing
if (typeof document !== 'undefined') {
  applyTheme(initialTheme)
  applyAccent(initialAccent, initialTheme)
  _applyDisplayPrefs(initialDisplay)
}
setFormatPrefs(initialFormat)

export const useStore = create((set, get) => ({
  // — theme / accent —
  theme: initialTheme,
  accent: initialAccent,
  setTheme: (theme) => {
    try { localStorage.setItem('ng-theme', theme) } catch {}
    applyTheme(theme)
    applyAccent(get().accent, theme)
    set({ theme })
  },
  setAccent: (accent) => {
    try { localStorage.setItem('ng-accent', accent) } catch {}
    applyAccent(accent, get().theme)
    set({ accent })
  },
  // — live alerts buffer (newest first) —
  alerts: [],
  pushAlert: (alert) =>
    set((s) => {
      const dedup = alert._id
        ? s.alerts.filter((a) => a._id !== alert._id)
        : s.alerts
      const next = [{ ...alert, _new: true }, ...dedup].slice(0, ALERT_BUFFER_CAP)
      // Schedule a pass that drops the _new flag after the sweep animation
      setTimeout(() => {
        set((s2) => ({
          alerts: s2.alerts.map((a) =>
            a._id === alert._id ? { ...a, _new: false } : a,
          ),
        }))
      }, 1400)
      // Optional audio cue. Respects rate-limiting in _beep.
      try { _beep(s.alertSound) } catch {}
      return { alerts: next }
    }),

  // Patch one alert's feedback in-place so the row dot + detail buttons
  // stay in sync after the user clicks Confirmed / False. Avoids a
  // full re-fetch of the alerts list.
  updateAlertFeedback: (alertId, feedback) =>
    set((s) => ({
      alerts: s.alerts.map((a) =>
        a._id === alertId ? { ...a, feedback } : a,
      ),
    })),

  // — filters (multi-select) —
  filterCategories: [],
  filterSeverities: [],
  toggleFilterCategory: (cat) =>
    set((s) => ({
      filterCategories: s.filterCategories.includes(cat)
        ? s.filterCategories.filter((c) => c !== cat)
        : [...s.filterCategories, cat],
    })),
  toggleFilterSeverity: (sev) =>
    set((s) => ({
      filterSeverities: s.filterSeverities.includes(sev)
        ? s.filterSeverities.filter((c) => c !== sev)
        : [...s.filterSeverities, sev],
    })),
  clearFilters: () => set({ filterCategories: [], filterSeverities: [] }),
  clearFilterCategories: () => set({ filterCategories: [] }),
  clearFilterSeverities: () => set({ filterSeverities: [] }),

  // — selected alert (for detail panel) —
  selectedAlertId: null,
  setSelectedAlertId: (id) => set({ selectedAlertId: id }),

  // — global modal slots (driven by both UI buttons and shortcuts) —
  // settingsOpen — Settings cog button + `g s` shortcut both toggle this.
  // shortcutSheetOpen — `?` shows the global keyboard reference card.
  // ipInfoIp — when set, the global IpInfoModal mounts for that IP.
  //   Triggered by the right-click context menu, the Forensics info
  //   button, and arc clicks on the world map.
  settingsOpen: false,
  setSettingsOpen: (v) => set({ settingsOpen: !!v }),
  shortcutSheetOpen: false,
  setShortcutSheetOpen: (v) => set({ shortcutSheetOpen: !!v }),
  ipInfoIp: null,
  openIpInfo: (ip) => set({ ipInfoIp: ip || null }),
  closeIpInfo: () => set({ ipInfoIp: null }),

  // — nav-badge metric: distinct countries seen in last 5 min —
  // Polled from App.jsx so multiple nav items don't duplicate the fetch.
  geoCountriesCount: 0,
  setGeoCountriesCount: (n) => set({ geoCountriesCount: Number(n) || 0 }),

  // — world-map arc highlight —
  // When the IP context menu's "Highlight on World map" action fires,
  // it sets this to the IP. The WorldMap component reads it: if set,
  // arcs and dots for *other* IPs render dim; the highlighted one is
  // emphasised. Clicking anywhere on the map or pressing Esc clears it.
  highlightedIp: null,
  setHighlightedIp: (ip) => set({ highlightedIp: ip || null }),
  clearHighlightedIp: () => set({ highlightedIp: null }),

  // — websocket state —
  wsState: 'idle', // idle | connecting | open | closed
  setWsState: (s) => set({ wsState: s }),

  // — capture status (polled) —
  captureStatus: {
    state: 'idle', interface: null, started_at: null, stopped_at: null,
    flows_seen: 0, alerts_emitted: 0, pid: null, exit_code: null, error: null,
  },
  fetchCaptureStatus: async () => {
    try {
      // In demo mode, replay status is what the dashboard cares about
      const dm = get().demoMode
      const cs = dm ? await api.replay.status() : await api.capture.status()
      set({ captureStatus: cs })
    } catch (e) {
      // Silently swallow — show stale state, the polling tick will retry
    }
  },

  // — detection preferences (persisted) —
  demoMode:    readPref(PREF_KEYS.demoMode, false),
  modelTrack:  readPref(PREF_KEYS.modelTrack, 'auto'),
  replaySpeed: readPref(PREF_KEYS.replaySpeed, 8),
  alertSound:  readPref(PREF_KEYS.alertSound, 'off'),
  setDemoMode:    (v) => { writePref(PREF_KEYS.demoMode, v);    set({ demoMode: v }) },
  setModelTrack:  (v) => { writePref(PREF_KEYS.modelTrack, v);  set({ modelTrack: v }) },
  setReplaySpeed: (v) => { writePref(PREF_KEYS.replaySpeed, v); set({ replaySpeed: v }) },
  setAlertSound:  (v) => { writePref(PREF_KEYS.alertSound, v);  set({ alertSound: v }) },

  // — display preferences (persisted, all WIRED) —
  showMitre:        readPref(PREF_KEYS.showMitre, true),
  compactDensity:   readPref(PREF_KEYS.compactDensity, false),
  reduceMotion:     readPref(PREF_KEYS.reduceMotion, false),
  timeFormat:       readPref(PREF_KEYS.timeFormat, '24'),       // '24' | '12'
  numberGrouping:   readPref(PREF_KEYS.numberGrouping, 'comma'),// 'comma' | 'thinspace'
  defaultFeedView:  readPref(PREF_KEYS.defaultFeedView, 'alerts'),
  kpiRefreshMs:     readPref(PREF_KEYS.kpiRefreshMs, 2000),
  setShowMitre:        (v) => { writePref(PREF_KEYS.showMitre, v); set({ showMitre: v }) },
  setCompactDensity:   (v) => { writePref(PREF_KEYS.compactDensity, v); set({ compactDensity: v }); _applyDisplayPrefs({ compactDensity: v }) },
  setReduceMotion:     (v) => { writePref(PREF_KEYS.reduceMotion, v); set({ reduceMotion: v }); _applyDisplayPrefs({ reduceMotion: v }) },
  setTimeFormat:       (v) => { writePref(PREF_KEYS.timeFormat, v); setFormatPrefs({ timeFormat: v }); set({ timeFormat: v }) },
  setNumberGrouping:   (v) => { writePref(PREF_KEYS.numberGrouping, v); setFormatPrefs({ numberGrouping: v }); set({ numberGrouping: v }) },
  setDefaultFeedView:  (v) => { writePref(PREF_KEYS.defaultFeedView, v); set({ defaultFeedView: v }) },
  setKpiRefreshMs:     (v) => { writePref(PREF_KEYS.kpiRefreshMs, v); set({ kpiRefreshMs: v }) },

  // — operator home location (for the world-map view) —
  // Used to pin RFC1918 / LAN flows somewhere on the map so internal
  // attacks (Kali VM -> host) are visible. Defaults to Karachi —
  // operator can change it manually or click "Detect" in Settings.
  homeLat:    readPref(PREF_KEYS.homeLat, 24.86),
  homeLon:    readPref(PREF_KEYS.homeLon, 67.01),
  homeLabel:  readPref(PREF_KEYS.homeLabel, 'Home'),
  setHomeLocation: (lat, lon, label) => {
    const la = Number(lat), lo = Number(lon)
    if (!Number.isFinite(la) || !Number.isFinite(lo)) return false
    writePref(PREF_KEYS.homeLat, la)
    writePref(PREF_KEYS.homeLon, lo)
    if (label !== undefined) writePref(PREF_KEYS.homeLabel, label)
    set({ homeLat: la, homeLon: lo, ...(label !== undefined && { homeLabel: label }) })
    return true
  },
  detectHomeLocation: async () => {
    // Two-tier detection so we work on networks where IP-geo services
    // are blocked (uBlock / Brave shields / corporate firewalls).
    //
    // 1. Browser Geolocation API — precise (~meters), free, no third
    //    party. Requires a user permission prompt the first time. Works
    //    on localhost (treated as a secure context).
    // 2. If the user denies it or it fails, fall back to free IP-geo
    //    HTTP services. We try ipapi.co first, then ipwho.is, then
    //    a couple of other public mirrors. Each gets ~3 seconds.
    //
    // Always reports the underlying error to the caller so the UI can
    // show something more useful than "failed".

    const persist = (la, lo, label) => {
      writePref(PREF_KEYS.homeLat, la)
      writePref(PREF_KEYS.homeLon, lo)
      writePref(PREF_KEYS.homeLabel, label)
      set({ homeLat: la, homeLon: lo, homeLabel: label })
    }

    // 1. Browser geolocation
    if (typeof navigator !== 'undefined' && navigator.geolocation) {
      try {
        const pos = await new Promise((resolve, reject) => {
          navigator.geolocation.getCurrentPosition(resolve, reject, {
            timeout: 8000, maximumAge: 60_000, enableHighAccuracy: false,
          })
        })
        const la = pos.coords.latitude
        const lo = pos.coords.longitude
        if (Number.isFinite(la) && Number.isFinite(lo)) {
          persist(la, lo, 'My location')
          return { ok: true, lat: la, lon: lo, label: 'My location', source: 'browser' }
        }
      } catch (e) {
        // PERMISSION_DENIED (1), POSITION_UNAVAILABLE (2), TIMEOUT (3)
        // Don't return yet — fall through to IP-geo fallback.
        console.warn('[detectHomeLocation] browser geolocation failed:', e?.message || e)
      }
    }

    // 2. IP-geo fallbacks. Each service returns coords in a slightly
    // different shape; the `extract` fn normalises them.
    const services = [
      {
        name: 'ipwho.is',
        url: 'https://ipwho.is/',
        extract: (j) => j && j.success !== false
          ? { lat: j.latitude, lon: j.longitude,
              label: [j.city, j.country].filter(Boolean).join(', ') || 'Detected' }
          : null,
      },
      {
        name: 'ipapi.co',
        url: 'https://ipapi.co/json/',
        extract: (j) => (j && j.latitude != null)
          ? { lat: j.latitude, lon: j.longitude,
              label: [j.city, j.country_name].filter(Boolean).join(', ') || 'Detected' }
          : null,
      },
      {
        name: 'geojs.io',
        url: 'https://get.geojs.io/v1/ip/geo.json',
        extract: (j) => {
          if (!j) return null
          const row = Array.isArray(j) ? j[0] : j
          return row && row.latitude != null
            ? { lat: parseFloat(row.latitude), lon: parseFloat(row.longitude),
                label: [row.city, row.country].filter(Boolean).join(', ') || 'Detected' }
            : null
        },
      },
    ]

    const errors = []
    for (const svc of services) {
      try {
        const ctrl = new AbortController()
        const timer = setTimeout(() => ctrl.abort(), 3500)
        const r = await fetch(svc.url, { signal: ctrl.signal })
        clearTimeout(timer)
        if (!r.ok) throw new Error(`HTTP ${r.status}`)
        const j = await r.json()
        const got = svc.extract(j)
        if (!got || !Number.isFinite(got.lat) || !Number.isFinite(got.lon)) {
          throw new Error('no coords in response')
        }
        persist(got.lat, got.lon, got.label)
        return { ok: true, lat: got.lat, lon: got.lon, label: got.label, source: svc.name }
      } catch (e) {
        errors.push(`${svc.name}: ${e?.message || e}`)
      }
    }
    return {
      ok: false,
      error: `All detection methods failed. ${errors.join(' | ')} — your network may be blocking these. Use manual entry instead.`,
    }
  },

  // — available datasets + tracks (loaded on demand) —
  replayDatasets: [],
  availableTracks: [],
  autoResolvedTrack: null,
  fetchReplayMeta: async () => {
    try {
      const [ds, tr] = await Promise.all([api.replay.datasets(), api.replay.tracks()])
      set({
        replayDatasets: ds.datasets || [],
        availableTracks: tr.tracks || [],
        autoResolvedTrack: tr.auto,
      })
    } catch {}
  },

  // — adaptive baseline —
  baseline: null,
  fetchBaseline: async () => {
    try {
      const b = await api.baseline()
      set({ baseline: b })
    } catch {}
  },

  // — version / meta —
  version: null,
  fetchVersion: async () => {
    try {
      const v = await api.version()
      set({ version: v })
    } catch {}
  },

  // — interfaces (loaded on demand for the picker) —
  interfaces: [],
  fetchInterfaces: async () => {
    try {
      const r = await api.capture.interfaces()
      set({ interfaces: r.interfaces || [] })
    } catch {}
  },

  // — bootstrap a recent-alerts snapshot when the page first loads —
  loadInitialAlerts: async () => {
    try {
      const r = await api.alerts.recent(50)
      const alerts = (r.alerts || []).map((a) => ({ ...a, _new: false }))
      set({ alerts })
    } catch {}
  },
}))
