// Number / time / severity formatting helpers.

// These format helpers run in deep hot paths (every row, every chart tick).
// We expose them as pure functions but they read live user preferences from
// the Zustand store. To avoid a circular import (store.js -> ws.js -> store.js),
// preferences are pulled lazily via a getter that the store updates when
// settings change. Default values mirror the store defaults.
let _prefs = {
  timeFormat: '24',           // '24' | '12'
  numberGrouping: 'comma',    // 'comma' | 'thinspace'
}
export function setFormatPrefs(prefs) {
  _prefs = { ..._prefs, ...prefs }
}

export function fmtNum(n) {
  if (n === null || n === undefined || Number.isNaN(n)) return '—'
  if (_prefs.numberGrouping === 'thinspace') {
    // Intl with locale 'fr-FR' gives narrow non-breaking space grouping.
    return new Intl.NumberFormat('fr-FR', { useGrouping: true }).format(n)
  }
  return new Intl.NumberFormat('en-US', { useGrouping: true }).format(n)
}

// Compact number for live counters (1.4k, 23.5M etc.)
export function fmtCompact(n) {
  if (n === null || n === undefined || Number.isNaN(n)) return '—'
  const v = Number(n)
  if (Math.abs(v) < 1000) return String(Math.round(v))
  if (Math.abs(v) < 1_000_000) return `${(v / 1000).toFixed(v < 10000 ? 1 : 0)}k`
  if (Math.abs(v) < 1_000_000_000) return `${(v / 1_000_000).toFixed(1)}M`
  return `${(v / 1_000_000_000).toFixed(2)}B`
}

export function fmtPct(n, digits = 1) {
  if (n === null || n === undefined || Number.isNaN(n)) return '—'
  return `${(n * 100).toFixed(digits)}%`
}

export function fmtFloat(n, digits = 4) {
  if (n === null || n === undefined || Number.isNaN(n)) return '—'
  return Number(n).toFixed(digits)
}

// 14:32:08 (24h) or 2:32:08 PM (12h)
export function fmtTime(value) {
  if (!value) return '—'
  const d = typeof value === 'string' ? new Date(value) : new Date(Number(value))
  if (Number.isNaN(d.getTime())) return '—'
  if (_prefs.timeFormat === '12') {
    const h24 = d.getHours()
    const h = ((h24 + 11) % 12) + 1
    const ampm = h24 >= 12 ? 'PM' : 'AM'
    const mm = String(d.getMinutes()).padStart(2, '0')
    const ss = String(d.getSeconds()).padStart(2, '0')
    return `${h}:${mm}:${ss} ${ampm}`
  }
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  const ss = String(d.getSeconds()).padStart(2, '0')
  return `${hh}:${mm}:${ss}`
}

export function fmtTimeShort(value) {
  if (!value) return '—'
  const d = typeof value === 'string' ? new Date(value) : new Date(Number(value))
  if (Number.isNaN(d.getTime())) return '—'
  if (_prefs.timeFormat === '12') {
    const h24 = d.getHours()
    const h = ((h24 + 11) % 12) + 1
    const ampm = h24 >= 12 ? 'pm' : 'am'
    const mm = String(d.getMinutes()).padStart(2, '0')
    return `${h}:${mm}${ampm}`
  }
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  return `${hh}:${mm}`
}

export function fmtRelative(timestampMs) {
  if (!timestampMs) return '—'
  const now = Date.now()
  const diffSec = Math.floor((now - Number(timestampMs)) / 1000)
  if (diffSec < 5) return 'just now'
  if (diffSec < 60) return `${diffSec}s ago`
  const m = Math.floor(diffSec / 60)
  if (m < 60) return `${m}m ago`
  const h = Math.floor(m / 60)
  if (h < 24) return `${h}h ago`
  const d = Math.floor(h / 24)
  return `${d}d ago`
}

export function fmtDuration(seconds) {
  if (seconds === null || seconds === undefined) return '—'
  const s = Math.floor(Number(seconds))
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  const r = s % 60
  if (m < 60) return `${m}m ${String(r).padStart(2, '0')}s`
  const h = Math.floor(m / 60)
  const rm = m % 60
  return `${h}h ${String(rm).padStart(2, '0')}m`
}

// Severity → palette color (CSS variable name)
export function severityColor(sev) {
  switch (sev) {
    case 'CRITICAL': return 'var(--color-critical)'
    case 'HIGH':     return 'var(--color-high)'
    case 'MEDIUM':   return 'var(--color-medium)'
    case 'LOW':      return 'var(--color-low)'
    default:         return 'var(--color-text-faint)'
  }
}

// Category palette — softer, calmer hues
export const CATEGORY_COLORS = {
  BENIGN:         '#465161',
  DDoS:           '#ef6e6e',
  DoS:            '#f0934a',
  PortScan:       '#6dc7d6',
  BruteForce:     '#e8b850',
  Bot:            '#b48ee0',
  WebAttack:      '#e589b8',
  Infiltration:   '#e87b85',
  ANOMALY:        '#7dccae',
  UNKNOWN_ATTACK: '#8a93a0',
}

export function categoryColor(cat) {
  return CATEGORY_COLORS[cat] || '#8a93a0'
}

// Stable sort key — used to keep chart series in deterministic order
// regardless of API row ordering. Prevents the "colors dance every refresh" bug.
export function categorySortKey(cat) {
  const order = [
    'DDoS', 'DoS', 'PortScan', 'BruteForce', 'Bot',
    'WebAttack', 'Infiltration', 'UNKNOWN_ATTACK', 'ANOMALY', 'BENIGN',
  ]
  const i = order.indexOf(cat)
  return i === -1 ? 999 : i
}

// Bytes → human-readable. Returns the number, separated for styled output.
export function fmtBytes(n) {
  if (!n && n !== 0) return '—'
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`
}

// Bytes/sec → Mbps (network-friendly unit, base 10)
export function fmtMbps(bps) {
  if (!bps && bps !== 0) return '—'
  const mbps = (bps * 8) / 1_000_000
  if (mbps < 1) return `${mbps.toFixed(2)} Mbps`
  if (mbps < 100) return `${mbps.toFixed(1)} Mbps`
  return `${Math.round(mbps)} Mbps`
}
