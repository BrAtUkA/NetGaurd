import { forwardRef, useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import {
  Search, ArrowLeft, Activity, Shield, Network, Clock,
  Flag, GitBranch, ChevronRight, X, BookmarkPlus, Trash2, Download,
  Info,
} from 'lucide-react'
import { api } from '../lib/api'
import { useStore } from '../lib/store'
import { useIpContextMenu } from '../components/Context/IpContextMenu'
import {
  fmtTime, fmtNum, fmtRelative, fmtBytes, fmtFloat,
} from '../lib/format'

// =====================================================================
// localStorage helpers — "recent investigations" and "saved queries"
// =====================================================================

const RECENT_KEY = 'ng-forensics-recent'
const SAVED_KEY  = 'ng-forensics-saved'

// Cap recents to a small number — the home page lays them out without
// a scrollable container, so anything past ~5 rows pushes the rest of
// the page off-viewport on shorter screens.
const RECENT_CAP = 5

function readRecents() {
  try {
    const raw = localStorage.getItem(RECENT_KEY)
    if (!raw) return []
    const arr = JSON.parse(raw)
    return Array.isArray(arr) ? arr.slice(0, RECENT_CAP) : []
  } catch { return [] }
}
function writeRecents(list) {
  try { localStorage.setItem(RECENT_KEY, JSON.stringify(list.slice(0, RECENT_CAP))) } catch {}
}
function recordRecent(ip) {
  const list = readRecents()
  const next = [{ ip, at: Date.now() }, ...list.filter((r) => r.ip !== ip)]
  writeRecents(next)
  return next
}

function readSaved() {
  try {
    const raw = localStorage.getItem(SAVED_KEY)
    if (!raw) return []
    const arr = JSON.parse(raw)
    return Array.isArray(arr) ? arr : []
  } catch { return [] }
}
function writeSaved(list) {
  try { localStorage.setItem(SAVED_KEY, JSON.stringify(list.slice(0, 20))) } catch {}
}
function saveQuery({ name, ip, windowSec }) {
  const list = readSaved()
  // Dedup by name
  const next = [{ name, ip, windowSec, at: Date.now() }, ...list.filter((q) => q.name !== name)]
  writeSaved(next)
  return next
}
function deleteSaved(name) {
  const list = readSaved().filter((q) => q.name !== name)
  writeSaved(list)
  return list
}

// =====================================================================
// SearchField — supports ref so the `/` shortcut can focus it.
// =====================================================================

// The input carries data-shortcut="search" so the global `/` shortcut
// in lib/shortcuts.js can find and focus it without a per-page hook.
const SearchField = forwardRef(function SearchField(
  { value, onChange, placeholder, kbd, width, autoFocus, onEnter },
  ref,
) {
  function handleKey(e) {
    if (e.key === 'Enter' && onEnter) onEnter(value)
  }
  return (
    <label className="search-input" style={{ width }}>
      <span className="si-icon"><Search size={15} strokeWidth={1.7} /></span>
      <input
        ref={ref}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={handleKey}
        placeholder={placeholder}
        autoFocus={autoFocus}
        data-shortcut="search"
      />
      {value ? (
        <button className="si-clear" type="button" onClick={() => onChange('')} aria-label="clear">
          <X size={11} strokeWidth={2} />
        </button>
      ) : kbd ? (
        <span className="si-kbd">{kbd}</span>
      ) : null}
    </label>
  )
})

// =====================================================================
// Outer router
// =====================================================================

export default function Forensics() {
  const { srcIp } = useParams()
  const navigate = useNavigate()
  const [search, setSearch] = useState(srcIp || '')

  if (!srcIp) {
    return <ForensicsHome onPick={(ip) => navigate(`/forensics/${ip}`)} />
  }
  return (
    <ForensicsDetail
      srcIp={srcIp}
      search={search}
      setSearch={setSearch}
      onSearch={(v) => navigate(v ? `/forensics/${v}` : '/forensics')}
    />
  )
}

// =====================================================================
// Homepage — hero search + quick-start + recent + top IPs + saved
// =====================================================================

function ForensicsHome({ onPick }) {
  const [query, setQuery] = useState('')
  const [topIps, setTopIps] = useState([])
  const [recents, setRecents] = useState(readRecents())
  const [saved, setSaved] = useState(readSaved())
  const [browseOpen, setBrowseOpen] = useState(false)
  const heroRef = useRef(null)
  const savedSectionRef = useRef(null)

  useEffect(() => {
    api.agg.topSourceIps(86400, 24)
      .then((r) => setTopIps(r.rows || []))
      .catch(() => {})
  }, [])

  function onSubmit(e) {
    e.preventDefault()
    if (query.trim()) onPick(query.trim())
  }

  function onScrollToSaved() {
    savedSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  return (
    <div className="h-full overflow-auto" style={{ background: 'var(--color-bg-page)' }}>
      <div className="max-w-[980px] mx-auto px-7 py-10">
        {/* Hero */}
        <div className="text-center mb-8">
          <div
            className="inline-flex items-center gap-2 px-3 py-[5px] rounded-full mb-4"
            style={{
              background: 'var(--color-card-2)',
              border: '1px solid var(--color-border)',
              color: 'var(--color-text-muted)',
              fontSize: 11.5, fontWeight: 500,
            }}
          >
            <Shield size={12} strokeWidth={1.7} style={{ color: 'var(--color-accent)' }} />
            Forensic investigation
          </div>
          <h1
            className="text-[30px] font-semibold mb-2"
            style={{ color: 'var(--color-text)', letterSpacing: '-0.025em' }}
          >
            What do you want to investigate?
          </h1>
          <p
            className="text-[14px] max-w-[540px] mx-auto mb-5"
            style={{ color: 'var(--color-text-faint)' }}
          >
            Search by IP. NetGuard joins flows + alerts on the fly via MongoDB{' '}
            <span className="mono" style={{ fontSize: 12.5 }}>$lookup</span>. Press{' '}
            <kbd
              className="mono text-[10.5px] px-1.5 py-[1px] rounded-sm border"
              style={{
                background: 'var(--color-card-2)',
                borderColor: 'var(--color-border)',
                color: 'var(--color-text-muted)',
              }}
            >
              /
            </kbd>{' '}
            anywhere to jump to the search.
          </p>
          <form onSubmit={onSubmit} className="inline-flex items-center gap-2">
            <SearchField
              ref={heroRef}
              value={query}
              onChange={setQuery}
              placeholder="e.g. 203.0.113.42"
              kbd="/"
              width={420}
              autoFocus
            />
            <button
              type="submit"
              className="btn btn-primary"
              disabled={!query.trim()}
              style={{ height: 38, opacity: query.trim() ? 1 : 0.4 }}
            >
              Investigate
            </button>
          </form>
        </div>

        {/* Quick start */}
        <div className="grid grid-cols-3 gap-3 mb-7">
          <QuickStart
            icon={<Network size={14} />}
            title="Browse top hosts"
            sub={`${topIps.length} hosts in last 24h · click to expand`}
            onClick={() => setBrowseOpen((v) => !v)}
          />
          <QuickStart
            icon={<Clock size={14} />}
            title="Open live monitor"
            sub="Jump back to the real-time alert feed"
            onClick={() => { window.location.hash = ''; window.location.pathname = '/' }}
          />
          <QuickStart
            icon={<Flag size={14} />}
            title="Saved queries"
            sub={saved.length === 0
              ? 'No saved queries yet — create one from a detail page'
              : `${saved.length} saved · jump to list`}
            onClick={onScrollToSaved}
          />
        </div>

        {/* Expanded "browse top hosts" panel */}
        {browseOpen && (
          <div className="card fade-in-up mb-6">
            <div className="card-hd">
              <span className="card-hd-title">All flagged hosts in last 24h</span>
              <button
                className="btn btn-ghost"
                style={{ height: 26, padding: '0 8px', fontSize: 11 }}
                onClick={() => setBrowseOpen(false)}
              >
                <X size={11} strokeWidth={2} /> close
              </button>
            </div>
            <div className="px-5 py-4 grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {topIps.length === 0 && (
                <div className="text-[12.5px]" style={{ color: 'var(--color-text-faint)' }}>
                  No flagged hosts in the last 24h.
                </div>
              )}
              {topIps.map((t) => (
                <button
                  key={t.src_ip}
                  type="button"
                  onClick={() => onPick(t.src_ip)}
                  className="flex items-center gap-3 text-left"
                  style={{
                    background: 'transparent',
                    padding: '8px 10px',
                    border: '1px solid var(--color-border)',
                    borderRadius: 8,
                    cursor: 'pointer',
                  }}
                  onMouseEnter={(e) => e.currentTarget.style.background = 'var(--color-hover)'}
                  onMouseLeave={(e) => e.currentTarget.style.background = 'transparent'}
                >
                  <span className="mono text-[12.5px] flex-1 truncate" style={{ color: 'var(--color-text)' }}>
                    {t.src_ip}
                  </span>
                  <span className="text-[11px]" style={{ color: 'var(--color-text-faint)' }}>
                    {(t.categories || []).slice(0, 2).join(' · ')}
                  </span>
                  <span className="mono kpi-value" style={{ fontSize: 12.5 }}>
                    {fmtNum(t.count)}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Two columns */}
        <div className="grid gap-4" style={{ gridTemplateColumns: '1.2fr 1fr' }}>
          {/* Recent investigations */}
          <div className="card">
            <div className="card-hd">
              <span className="card-hd-title">Recent investigations</span>
              <button
                className="btn btn-ghost"
                style={{ height: 24, padding: '0 8px', fontSize: 11 }}
                onClick={() => { writeRecents([]); setRecents([]) }}
                disabled={recents.length === 0}
              >
                Clear
              </button>
            </div>
            <div>
              {recents.length === 0 ? (
                <div
                  className="px-5 py-8 text-center text-[12.5px]"
                  style={{ color: 'var(--color-text-faint)' }}
                >
                  No recent investigations yet. Search an IP to get started.
                </div>
              ) : recents.slice(0, RECENT_CAP).map((r) => (
                <button
                  key={r.ip}
                  type="button"
                  onClick={() => onPick(r.ip)}
                  style={{
                    display: 'grid', gridTemplateColumns: '1fr auto', gap: 12,
                    padding: '12px 20px', borderBottom: '1px solid var(--color-divider)',
                    background: 'transparent', border: 'none', cursor: 'pointer',
                    textAlign: 'left', width: '100%',
                    transition: 'background 140ms ease',
                  }}
                  onMouseEnter={(e) => e.currentTarget.style.background = 'var(--color-hover)'}
                  onMouseLeave={(e) => e.currentTarget.style.background = 'transparent'}
                >
                  <div className="min-w-0">
                    <div className="mono text-[13px] font-medium" style={{ color: 'var(--color-text)' }}>
                      {r.ip}
                    </div>
                    <div className="text-[11.5px]" style={{ color: 'var(--color-text-faint)' }}>
                      Investigated {fmtRelative(r.at)}
                    </div>
                  </div>
                  <ChevronRight size={13} strokeWidth={1.6} style={{ color: 'var(--color-text-faint)' }} />
                </button>
              ))}
            </div>
          </div>

          {/* Top + Saved column */}
          <div className="flex flex-col gap-4">
            {/* Top suspicious IPs */}
            <div className="card">
              <div className="card-hd">
                <span className="card-hd-title">Top suspicious IPs</span>
                <span className="card-hd-meta">last 24h</span>
              </div>
              <div className="px-5 py-4 flex flex-col gap-2.5">
                {topIps.length === 0 && (
                  <div className="text-[12px] text-center py-3" style={{ color: 'var(--color-text-faint)' }}>
                    No suspicious IPs.
                  </div>
                )}
                {topIps.slice(0, 5).map((t) => (
                  <button
                    key={t.src_ip}
                    type="button"
                    onClick={() => onPick(t.src_ip)}
                    style={{
                      display: 'flex', alignItems: 'center', gap: 10,
                      background: 'transparent', border: 'none', padding: '4px 0',
                      cursor: 'pointer', textAlign: 'left',
                    }}
                  >
                    <span className="mono text-[12.5px] flex-1 truncate" style={{ color: 'var(--color-text)' }}>
                      {t.src_ip}
                    </span>
                    <span className="text-[11px] truncate" style={{ color: 'var(--color-text-faint)' }}>
                      {(t.categories || []).slice(0, 2).join(' · ')}
                    </span>
                    <span className="mono kpi-value" style={{ fontSize: 12.5 }}>
                      {fmtNum(t.count)}
                    </span>
                  </button>
                ))}
              </div>
            </div>

            {/* Saved queries */}
            <div className="card" ref={savedSectionRef}>
              <div className="card-hd">
                <span className="card-hd-title">Saved queries</span>
                <span className="card-hd-meta">{saved.length} saved</span>
              </div>
              <div>
                {saved.length === 0 ? (
                  <div
                    className="px-5 py-6 text-center text-[12.5px]"
                    style={{ color: 'var(--color-text-faint)' }}
                  >
                    No saved queries yet. Use{' '}
                    <BookmarkPlus size={11} strokeWidth={1.7} style={{ display: 'inline', verticalAlign: '-2px' }} />{' '}
                    on any IP detail page to save a query.
                  </div>
                ) : saved.map((q) => (
                  <div
                    key={q.name}
                    style={{
                      padding: '12px 20px',
                      borderBottom: '1px solid var(--color-divider)',
                      display: 'flex', alignItems: 'center', gap: 10,
                    }}
                  >
                    <GitBranch size={14} strokeWidth={1.6} style={{ color: 'var(--color-text-faint)' }} />
                    <button
                      type="button"
                      onClick={() => onPick(q.ip)}
                      className="flex-1 min-w-0 text-left"
                      style={{ background: 'transparent', border: 'none', cursor: 'pointer' }}
                    >
                      <div className="text-[12.5px] font-medium" style={{ color: 'var(--color-text)' }}>
                        {q.name}
                      </div>
                      <div className="mono text-[11px] truncate" style={{ color: 'var(--color-text-faint)' }}>
                        {q.ip} · last {Math.round((q.windowSec || 3600) / 60)} min
                      </div>
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ width: 28, height: 28, padding: 0 }}
                      onClick={() => setSaved(deleteSaved(q.name))}
                      title="Delete saved query"
                    >
                      <Trash2 size={12} strokeWidth={1.7} />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

function QuickStart({ icon, title, sub, onClick }) {
  return (
    <button
      type="button"
      className="card"
      onClick={onClick}
      style={{
        padding: 14, display: 'flex', alignItems: 'center', gap: 12,
        cursor: 'pointer', textAlign: 'left', transition: 'all 140ms ease',
      }}
      onMouseEnter={(e) => {
        e.currentTarget.style.borderColor = 'var(--color-border-strong)'
        e.currentTarget.style.background = 'var(--color-hover)'
      }}
      onMouseLeave={(e) => {
        e.currentTarget.style.borderColor = 'var(--color-border)'
        e.currentTarget.style.background = 'var(--color-card)'
      }}
    >
      <span
        className="inline-flex items-center justify-center shrink-0"
        style={{
          width: 32, height: 32, borderRadius: 8,
          background: 'var(--color-accent-soft)', color: 'var(--color-accent-ink)',
        }}
      >
        {icon}
      </span>
      <div className="flex-1 min-w-0">
        <div className="text-[12.5px] font-medium mb-0.5" style={{ color: 'var(--color-text)' }}>
          {title}
        </div>
        <div className="text-[11.5px] truncate" style={{ color: 'var(--color-text-faint)' }}>
          {sub}
        </div>
      </div>
      <ChevronRight size={14} strokeWidth={1.6} style={{ color: 'var(--color-text-faint)', flexShrink: 0 }} />
    </button>
  )
}

// =====================================================================
// Detail page — summary cards + timeline + save query + export
// =====================================================================

function ForensicsDetail({ srcIp, search, setSearch, onSearch }) {
  const [rows, setRows] = useState(null)
  const [windowSec, setWindowSec] = useState(3600)
  const [savePromptOpen, setSavePromptOpen] = useState(false)
  const [saveName, setSaveName] = useState('')
  const [savedFlash, setSavedFlash] = useState(false)
  const searchRef = useRef(null)
  // Timeline-entry modal — clicking a timeline row opens this with the
  // full flow detail (model scores, MITRE if alert, feedback buttons).
  const [selectedRow, setSelectedRow] = useState(null)
  // IP-info modal is global; drive it through the store so the same
  // path is used by the header button, the context menu, and the
  // world-map arc click.
  const openIpInfo = useStore((s) => s.openIpInfo)
  const openIpMenu = useIpContextMenu()

  useEffect(() => { recordRecent(srcIp) }, [srcIp])

  useEffect(() => {
    let alive = true
    setRows(null)
    api.agg.ipForensicTimeline(srcIp, windowSec, 500)
      .then((r) => alive && setRows(r.rows || []))
      .catch(() => alive && setRows([]))
    return () => { alive = false }
  }, [srcIp, windowSec])

  const total = rows ? rows.length : 0
  const alerted = rows ? rows.filter((r) => r.alert).length : 0
  const highestSev = rows
    ? rows.reduce((max, r) => {
        const sev = r.alert?.severity
        const rank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }
        return (rank[sev] || 0) > (rank[max] || 0) ? sev : max
      }, null)
    : null

  const handleSaveSubmit = useCallback(() => {
    if (!saveName.trim()) return
    saveQuery({ name: saveName.trim(), ip: srcIp, windowSec })
    setSaveName('')
    setSavePromptOpen(false)
    setSavedFlash(true)
    setTimeout(() => setSavedFlash(false), 1800)
  }, [saveName, srcIp, windowSec])

  function handleExport() {
    const payload = {
      report_generated_at: new Date().toISOString(),
      source_ip: srcIp,
      window_seconds: windowSec,
      window_minutes: Math.round(windowSec / 60),
      summary: {
        total_flows: total,
        alerted_flows: alerted,
        highest_severity: highestSev,
        alert_percentage: total > 0 ? Math.round(alerted / total * 100) : 0,
      },
      timeline: rows || [],
    }
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
    const a = document.createElement('a')
    a.href = url
    a.download = `netguard-report-${srcIp}-${ts}.json`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  return (
    <div
      className="h-full flex flex-col min-h-0 overflow-auto"
      style={{ background: 'var(--color-bg-page)' }}
    >
      {/* Header */}
      <div className="px-7 pt-6 pb-4 flex items-center justify-between gap-4 flex-wrap">
        <div className="flex items-center gap-3.5">
          <button
            className="btn btn-ghost"
            style={{ width: 36, padding: 0 }}
            onClick={() => onSearch('')}
            aria-label="back"
          >
            <ArrowLeft size={15} strokeWidth={1.7} />
          </button>
          <div>
            <div className="eyebrow mb-0.5">Source IP</div>
            <div className="flex items-baseline gap-2.5">
              <span
                className="mono font-semibold"
                style={{ fontSize: 22, letterSpacing: '-0.01em', cursor: 'context-menu' }}
                onContextMenu={(e) => openIpMenu(e, srcIp)}
                title={`Right-click for actions on ${srcIp}`}
              >
                {srcIp}
              </span>
              {/* IP details — opens an in-app modal with the merged
                  geo + RDAP + reverse-DNS + flow-history bundle. No
                  external page; all sources are queried server-side
                  via /api/geo/details. */}
              <button
                type="button"
                onClick={() => openIpInfo(srcIp)}
                title="IP details — geo, registry, abuse contacts, your traffic"
                aria-label={`Details for ${srcIp}`}
                className="inline-flex items-center justify-center rounded-md"
                style={{
                  width: 24, height: 24,
                  color: 'var(--color-text-muted)',
                  background: 'var(--color-card-2)',
                  border: '1px solid var(--color-border)',
                  cursor: 'pointer',
                  padding: 0,
                  transition: 'all 140ms ease',
                }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.color = 'var(--color-accent)'
                  e.currentTarget.style.borderColor = 'var(--color-accent)'
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.color = 'var(--color-text-muted)'
                  e.currentTarget.style.borderColor = 'var(--color-border)'
                }}
              >
                <Info size={12} strokeWidth={1.8} />
              </button>
              {alerted > 0 && (
                <span className="sev-badge" data-sev={highestSev || 'LOW'} style={{ height: 22, padding: '0 10px' }}>
                  <span className="dot" />
                  {alerted > 1 ? `${alerted} alerts` : 'Active threat'}
                </span>
              )}
            </div>
          </div>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault()
            const v = search.trim()
            if (v && v !== srcIp) onSearch(v)
          }}
          className="flex items-center gap-2.5"
        >
          <SearchField ref={searchRef} value={search} onChange={setSearch} kbd="/" width={240} />
          <select
            value={windowSec}
            onChange={(e) => setWindowSec(parseInt(e.target.value))}
            className="btn"
            style={{ padding: '0 12px' }}
          >
            <option value={300}>Last 5 min</option>
            <option value={1800}>Last 30 min</option>
            <option value={3600}>Last 1 hour</option>
            <option value={86400}>Last 24 hours</option>
          </select>
          <button
            type="button"
            className="btn"
            onClick={() => setSavePromptOpen(true)}
            title="Save this IP + window as a named query"
          >
            <BookmarkPlus size={13} strokeWidth={1.7} />
            {savedFlash ? 'Saved!' : 'Save query'}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleExport}
            disabled={!rows || rows.length === 0}
            title="Download a JSON forensic report of this timeline"
          >
            <Download size={13} strokeWidth={1.7} />
            Export report
          </button>
        </form>
      </div>

      {/* Save-query inline prompt */}
      {savePromptOpen && (
        <div className="px-7 pb-3">
          <div className="card flex items-center gap-2.5 px-4 py-3 fade-in-up">
            <BookmarkPlus size={14} strokeWidth={1.7} style={{ color: 'var(--color-accent)' }} />
            <span className="text-[12.5px]" style={{ color: 'var(--color-text-muted)' }}>
              Save <span className="mono" style={{ color: 'var(--color-text)' }}>{srcIp}</span> over {Math.round(windowSec / 60)} min as:
            </span>
            <input
              type="text"
              className="flex-1 px-3 h-8 rounded-md text-[12.5px]"
              style={{
                background: 'var(--color-card-2)',
                border: '1px solid var(--color-border)',
                color: 'var(--color-text)',
                outline: 'none',
              }}
              autoFocus
              placeholder='e.g. "203.0.113.42 — Friday DDoS"'
              value={saveName}
              onChange={(e) => setSaveName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') handleSaveSubmit()
                if (e.key === 'Escape') setSavePromptOpen(false)
              }}
            />
            <button
              type="button"
              className="btn btn-primary"
              style={{ height: 32, padding: '0 14px' }}
              onClick={handleSaveSubmit}
              disabled={!saveName.trim()}
            >
              Save
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              style={{ height: 32, padding: '0 10px' }}
              onClick={() => setSavePromptOpen(false)}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Summary */}
      <div className="px-7 pb-5 grid grid-cols-4 gap-3.5">
        <SummaryCard label="Total flows" value={fmtNum(total)} />
        <SummaryCard
          label="Alerted flows"
          value={fmtNum(alerted)}
          sub={total > 0 ? `${Math.round(alerted / total * 100)}% of total` : ''}
          accent={alerted > 0 ? 'var(--color-high-ink)' : undefined}
        />
        <SummaryCard
          label="Highest severity"
          value={highestSev ? highestSev.charAt(0) + highestSev.slice(1).toLowerCase() : '—'}
          accent={highestSev === 'CRITICAL' ? 'var(--color-crit-ink)'
                : highestSev === 'HIGH' ? 'var(--color-high-ink)'
                : undefined}
        />
        <SummaryCard label="Window" value={`${Math.floor(windowSec / 60)} min`} />
      </div>

      {/* Timeline */}
      <div className="px-7 pb-7 flex-1 min-h-0">
        <div className="card">
          <div className="card-hd">
            <div className="flex items-center gap-3">
              <span className="card-hd-title">Activity timeline</span>
              {total > 0 && <span className="live-dot" />}
            </div>
            <span className="card-hd-meta">
              {total > 0 ? `${total} flows · MongoDB $lookup` : 'no flows'}
            </span>
          </div>
          <div>
            {rows === null && (
              <div className="py-10 text-center text-[12px]" style={{ color: 'var(--color-text-faint)' }}>
                Loading…
              </div>
            )}
            {rows && rows.length === 0 && (
              <div className="py-14 flex flex-col items-center gap-3" style={{ color: 'var(--color-text-faint)' }}>
                <Activity size={28} strokeWidth={1.2} />
                <div className="text-[12px]">
                  No flows from this IP in the {Math.floor(windowSec / 60)}-minute window
                </div>
              </div>
            )}
            {rows && rows.map((row, i) => (
              <TimelineRow
                key={i}
                row={row}
                first={i === 0}
                last={i === rows.length - 1}
                onClick={setSelectedRow}
              />
            ))}
          </div>
        </div>
      </div>

      {/* The IpInfoModal is mounted globally in App.jsx; just trigger it. */}

      {selectedRow && (
        <TimelineEntryModal
          row={selectedRow}
          onClose={() => setSelectedRow(null)}
          onFeedbackChanged={(flowId, feedback) => {
            // Patch the timeline row in place so the dot updates and a
            // re-open of the same row still shows the saved verdict.
            setRows((prev) => prev?.map((r) =>
              r._id === flowId ? { ...r, feedback } : r
            ))
            setSelectedRow((prev) => prev && prev._id === flowId
              ? { ...prev, feedback } : prev)
          }}
        />
      )}
    </div>
  )
}

function SummaryCard({ label, value, sub, accent }) {
  return (
    <div className="card" style={{ padding: 18 }}>
      <div className="eyebrow mb-1.5">{label}</div>
      <div className="kpi-value" style={{ fontSize: 26, color: accent || 'var(--color-text)' }}>
        {value}
      </div>
      {sub && (
        <div className="text-[11.5px] mt-1" style={{ color: 'var(--color-text-faint)' }}>
          {sub}
        </div>
      )}
    </div>
  )
}

function TimelineRow({ row, first, last, onClick }) {
  const a = row.alert
  const sev = a?.severity
  const isOutbound = row.direction === 'outbound'
  // Operator-friendly framing of who initiated what:
  //   outbound -> "this IP talked TO" remote
  //   inbound  -> remote "talked TO this IP"
  const dirLabel  = isOutbound ? '→ to' : '← from'
  const remoteIp  = isOutbound ? row.dst_ip   : row.src_ip
  const remotePort = isOutbound ? row.dst_port : row.src_port
  const fb = row.feedback?.label || null
  return (
    <div
      data-sev={sev || 'LOW'}
      role="button"
      tabIndex={0}
      onClick={() => onClick?.(row)}
      onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onClick?.(row) } }}
      style={{
        display: 'grid', gridTemplateColumns: '120px 32px 1fr auto',
        alignItems: 'stretch',
        borderBottom: last ? 'none' : '1px solid var(--color-divider)',
        cursor: 'pointer',
        transition: 'background 140ms ease',
      }}
      onMouseEnter={(e) => e.currentTarget.style.background = 'var(--color-hover)'}
      onMouseLeave={(e) => e.currentTarget.style.background = 'transparent'}
    >
      <div style={{ padding: '14px 0 14px 24px', display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
        <div className="mono text-[12px] font-medium" style={{ color: 'var(--color-text)' }}>
          {fmtTime(row.timestamp || row.timestamp_ms)}
        </div>
        <div className="text-[11px] mt-0.5" style={{ color: 'var(--color-text-faint)' }}>
          {fmtRelative(row.timestamp_ms)}
        </div>
      </div>

      <div style={{ position: 'relative', display: 'flex', justifyContent: 'center' }}>
        {!first && (
          <div style={{ position: 'absolute', top: 0, bottom: '50%', width: 2, background: 'var(--color-divider)' }} />
        )}
        {!last && (
          <div style={{ position: 'absolute', top: '50%', bottom: 0, width: 2, background: 'var(--color-divider)' }} />
        )}
        <div
          style={{
            position: 'relative', top: 'calc(50% - 6px)',
            width: 12, height: 12, borderRadius: 999,
            background: a ? 'var(--sev-dot)' : 'var(--color-card)',
            border: a ? '2px solid var(--color-card)' : '2px solid var(--color-border-strong)',
            boxShadow: a ? '0 0 0 3px var(--sev-bg)' : 'none',
          }}
        />
      </div>

      <div style={{ padding: '14px 0', minWidth: 0 }}>
        <div className="flex items-center gap-2.5 mb-1.5 flex-wrap">
          {/* Direction badge — reads as "to remote" / "from remote" */}
          <span
            className="inline-flex items-center gap-1 h-[22px] px-2 rounded-full text-[11px] font-medium"
            style={{
              background: 'var(--color-card-2)',
              border: '1px solid var(--color-border)',
              color: 'var(--color-text-muted)',
            }}
            title={isOutbound ? 'This IP initiated the flow' : 'Remote initiated the flow'}
          >
            {dirLabel}
          </span>
          {a ? (
            <>
              <span className="sev-badge"><span className="dot" />{a.category}</span>
              <span className="mono text-[12px]" style={{ color: 'var(--color-text-muted)' }}>
                {a.confidence != null ? `${(a.confidence * 100).toFixed(1)}%` : '—'}
              </span>
              {a.decision_signal && (
                <span className="text-[11.5px]" style={{ color: 'var(--color-text-faint)' }}>
                  {a.decision_signal}
                </span>
              )}
              {a.mitre_technique_id && (
                <span
                  className="mono text-[11px] px-2 py-[2px] rounded-full"
                  style={{ background: 'var(--color-info-bg)', color: 'var(--color-info-ink)' }}
                >
                  {a.mitre_technique_id}
                </span>
              )}
            </>
          ) : (
            <span
              className="inline-flex items-center gap-1.5 h-[22px] px-2 rounded-full text-[11.5px] font-medium"
              style={{ background: 'var(--color-card-2)', color: 'var(--color-text-muted)' }}
            >
              <Activity size={11} strokeWidth={1.6} />
              Benign
            </span>
          )}
          {/* AS / network — read at a glance */}
          {row.dst_as_name && (
            <span className="text-[11px] truncate" style={{ color: 'var(--color-text-faint)' }}>
              · {row.dst_as_name}
            </span>
          )}
          {/* Feedback dot mirrors the alert-feed convention. */}
          {fb && (
            <span
              className="ml-auto w-1.5 h-1.5 rounded-full shrink-0"
              style={{
                background: (fb === 'confirmed' || fb === 'true_positive')
                  ? 'var(--color-low-dot)'
                  : 'var(--color-crit-dot)',
              }}
              title={`feedback: ${fb}`}
            />
          )}
        </div>
        <div className="mono text-[12.5px] truncate" style={{ color: a ? 'var(--color-text)' : 'var(--color-text-muted)' }}>
          {remoteIp}<span style={{ color: 'var(--color-text-faint)' }}>:{remotePort}</span>
          <span style={{ color: 'var(--color-text-faint)' }}>{' · '}{row.protocol_name}</span>
          {row.duration_ms != null && (
            <span style={{ color: 'var(--color-text-faint)' }}>
              {' · '}{fmtNum(Math.round(row.duration_ms))} ms
            </span>
          )}
        </div>
      </div>

      <div
        style={{
          padding: '14px 24px', display: 'flex', flexDirection: 'column',
          alignItems: 'flex-end', justifyContent: 'center', gap: 2,
        }}
      >
        <span className="mono text-[12px] font-medium" style={{ color: 'var(--color-text)' }}>
          {fmtNum(row.total_packets)} pkt
        </span>
        <span className="mono text-[11px]" style={{ color: 'var(--color-text-faint)' }}>
          {fmtBytes(row.total_bytes)}
        </span>
      </div>
    </div>
  )
}

// Modal for a single timeline entry. Shows everything we know about
// the flow: direction, full identity, model scores, flow stats,
// MITRE technique if the flow alerted, feedback controls, and a
// shortcut to the IP-info modal for the remote endpoint.
function TimelineEntryModal({ row, onClose, onFeedbackChanged }) {
  const openIpInfo = useStore((s) => s.openIpInfo)
  const [feedback, setFeedback] = useState(row?.feedback?.label || null)
  const [reason, setReason]     = useState(row?.feedback?.reason || '')
  const [pending, setPending]   = useState(false)
  const [err, setErr]           = useState(null)

  useEffect(() => {
    const h = (e) => { if (e.key === 'Escape') onClose?.() }
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [onClose])

  if (!row) return null
  const a = row.alert
  // Pick local / remote from the network's perspective, not the page
  // query. NetGuard already chose which endpoint is "remote" (the
  // public side) at capture time and stamped it on `remote_ip`;
  // every geo / ASN field on the flow doc describes THAT endpoint.
  // So we mirror that here: remote = remote_ip, local = whichever
  // side isn't remote_ip. If for some reason remote_ip is missing,
  // we fall back to assuming src=local, dst=remote.
  const remoteIp = row.remote_ip || row.dst_ip
  const remoteIsSrc  = remoteIp === row.src_ip
  const remoteIsDst  = remoteIp === row.dst_ip
  const remotePort = remoteIsSrc ? row.src_port : row.dst_port
  const localIp    = remoteIsSrc ? row.dst_ip   : row.src_ip
  const localPort  = remoteIsSrc ? row.dst_port : row.src_port
  // Direction labels reflect the *network's* point of view, NOT
  // the page-IP query. If the remote side was the source, the
  // flow was inbound to the local network; if the remote was the
  // destination, the flow was outbound from the local network.
  const isInbound  = remoteIsSrc
  const isOutbound = remoteIsDst && !remoteIsSrc
  const isAttack   = a != null
  const conf       = a?.confidence != null ? (a.confidence * 100).toFixed(2) : null
  const binPct     = row.binary_attack_prob != null
    ? (row.binary_attack_prob * 100).toFixed(2) : null

  async function submitFeedback(label) {
    if (!row._id || pending) return
    setPending(true); setErr(null)
    const cleanReason = reason.trim() || null
    try {
      await api.flows.setFeedback(row._id, label, cleanReason)
      setFeedback(label)
      onFeedbackChanged?.(row._id, {
        label, reason: cleanReason, by: 'operator',
        at: new Date().toISOString(),
      })
    } catch (e) {
      setErr('Could not save feedback')
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-window"
        onClick={(e) => e.stopPropagation()}
        style={{
          width: 'min(720px, 92vw)',
          height: 'auto', maxHeight: '88vh',
          display: 'flex', flexDirection: 'column',
          overflow: 'hidden',
        }}
      >
        {/* Header */}
        <div
          style={{
            padding: '18px 24px 14px',
            borderBottom: '1px solid var(--color-divider)',
            background: 'linear-gradient(180deg, var(--color-card-2), transparent)',
          }}
        >
          <div className="flex items-center gap-2.5 flex-wrap mb-2">
            <span
              className="inline-flex items-center gap-1 h-[22px] px-2.5 rounded-full text-[11px] font-semibold"
              style={{
                background: 'var(--color-card-2)',
                border: '1px solid var(--color-border)',
                color: 'var(--color-text-muted)',
              }}
            >
              {isInbound ? '↓ inbound' : isOutbound ? '↑ outbound' : '↔ local'}
            </span>
            {isAttack ? (
              <span className="sev-badge" data-sev={a.severity}>
                <span className="dot" />
                {a.category}
              </span>
            ) : (
              <span
                className="inline-flex items-center gap-1.5 h-[22px] px-2 rounded-full text-[11.5px] font-medium"
                style={{ background: 'var(--color-card-2)', color: 'var(--color-text-muted)' }}
              >
                <Activity size={11} strokeWidth={1.6} />
                Benign
              </span>
            )}
            {feedback && (
              <span
                className="inline-flex items-center gap-1 h-[20px] px-2 rounded-full text-[10.5px] font-semibold"
                style={{
                  background: (feedback === 'confirmed' || feedback === 'true_positive')
                    ? 'var(--color-low-bg, #ecfdf5)'
                    : 'var(--color-crit-bg, #fef2f2)',
                  color: (feedback === 'confirmed' || feedback === 'true_positive')
                    ? 'var(--color-low-ink, #047857)'
                    : 'var(--color-crit-ink, #b91c1c)',
                }}
              >
                {(feedback === 'confirmed' || feedback === 'true_positive') ? 'Confirmed' : 'False'}
              </span>
            )}
            <button
              type="button"
              onClick={onClose}
              aria-label="close"
              className="btn btn-ghost ml-auto"
              style={{ width: 32, height: 32, padding: 0 }}
            >
              <X size={14} strokeWidth={1.8} />
            </button>
          </div>
          <div className="mono text-[13px]" style={{ color: 'var(--color-text)' }}>
            {row.src_ip}<span style={{ color: 'var(--color-text-faint)' }}>:{row.src_port}</span>
            <span style={{ color: 'var(--color-text-faint)' }}> → </span>
            {row.dst_ip}<span style={{ color: 'var(--color-text-faint)' }}>:{row.dst_port}</span>
            <span style={{ color: 'var(--color-text-faint)' }}>
              {' · '}{row.protocol_name}
              {' · '}{fmtTime(row.timestamp || row.timestamp_ms)}
              {' · '}{fmtRelative(row.timestamp_ms)}
            </span>
          </div>
        </div>

        {/* Body */}
        <div
          style={{
            flex: 1, minHeight: 0, overflowY: 'auto',
            padding: '18px 24px 22px',
            display: 'flex', flexDirection: 'column', gap: 18,
          }}
        >
          {/* Connection — both endpoints + direction at the top.
              We split into TWO sections (Local / Remote endpoint) so
              it's unambiguous which side each metadata row describes.
              The geo + ASN columns belong to the remote endpoint —
              that's where the flow doc stores them anyway. */}
          <DSection title="Local endpoint (your network)">
            <DKV label="Address"   value={`${localIp}:${localPort}`} mono />
            <DKV label="Direction" value={
              isInbound
                ? '↓ inbound (remote contacted local)'
                : isOutbound
                  ? '↑ outbound (local contacted remote)'
                  : '↔ same side (LAN-only flow)'
            } />
          </DSection>

          <DSection title="Remote endpoint">
            <DKV label="Address"   value={`${remoteIp}:${remotePort}`} mono />
            {row.dst_country_name && (
              <DKV label="Country" value={`${row.dst_country_name} (${row.dst_country})`} />
            )}
            {row.dst_city && <DKV label="City" value={row.dst_city} />}
            {row.dst_as_name && (
              <DKV label="Network" value={
                <>
                  {row.dst_as_name}{' '}
                  {row.dst_asn && (
                    <span className="mono text-[10.5px]" style={{ color: 'var(--color-text-faint)' }}>
                      {row.dst_asn}
                    </span>
                  )}
                </>
              } />
            )}
          </DSection>

          <DSection title="Flow">
            <DKV label="Protocol"  value={`${row.protocol_name} (${row.protocol_num})`} />
            <DKV label="Flow id"   value={row._id ? String(row._id).slice(-12) : '—'} mono dim />
          </DSection>

          {/* Model scores */}
          <DSection title="Model scores">
            <DKV label="Predicted class" value={row.category || '—'} />
            <DKV label="Confidence"      value={conf != null ? `${conf}%` : (
              row.confidence != null ? `${(row.confidence * 100).toFixed(2)}%` : '—'
            )} />
            <DKV label="Binary attack"   value={binPct != null ? `${binPct}%` : '—'} mono />
            <DKV label="K-Means dist."   value={`${fmtFloat(row.kmeans_distance, 3)}${row.is_anomaly ? ' · anomalous' : ''}`} mono />
            <DKV label="Triggered alert" value={row.is_alert ? 'yes' : 'no'} dim={!row.is_alert} />
          </DSection>

          {/* Flow stats */}
          <DSection title="Flow statistics">
            <DKV label="Duration"      value={row.duration_ms != null ? `${fmtNum(Math.round(row.duration_ms))} ms` : '—'} mono />
            <DKV label="Packets"       value={fmtNum(row.total_packets)} mono />
            <DKV label="Bytes"         value={fmtBytes(row.total_bytes)} mono />
            <DKV label="Fwd / Bwd"     value={`${fmtNum(row.fwd_packets)} / ${fmtNum(row.bwd_packets)}`} mono />
            <DKV label="SYN / RST / FIN"
                 value={`${fmtNum(row.syn_count)} / ${fmtNum(row.rst_count)} / ${fmtNum(row.fin_count)}`}
                 mono
                 dim={!row.syn_count && !row.rst_count && !row.fin_count} />
            <DKV label="Avg pkt size"
                 value={row.total_packets > 0
                   ? `${Math.round(row.total_bytes / row.total_packets)} B`
                   : '—'}
                 mono />
          </DSection>

          {/* MITRE / signal — only when this flow alerted */}
          {a && (a.mitre_technique_id || a.decision_signal || a.mitre_description) && (
            <DSection title="MITRE ATT&CK">
              {a.mitre_technique_id && (
                <DKV label="Technique"
                     value={`${a.mitre_technique_id}${a.mitre_technique_name ? ' · ' + a.mitre_technique_name : ''}`} />
              )}
              {a.mitre_tactic && <DKV label="Tactic" value={a.mitre_tactic} />}
              {a.decision_signal && <DKV label="Decision signal" value={a.decision_signal} mono />}
              {a.mitre_description && (
                <div style={{ gridColumn: '1 / -1', marginTop: 4 }}>
                  <div
                    className="text-[12.5px] leading-[1.55] max-w-prose"
                    style={{ color: 'var(--color-text-muted)' }}
                  >
                    {a.mitre_description}
                  </div>
                </div>
              )}
            </DSection>
          )}

          {/* Optional note for feedback */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Optional note — why this verdict?"
              maxLength={280}
              className="w-full text-[12px] px-2.5 py-1.5 rounded-md"
              style={{
                background: 'var(--color-card-2)',
                border: '1px solid var(--color-border)',
                color: 'var(--color-text)',
                outline: 'none',
              }}
            />
            {err && (
              <div
                className="text-[11.5px] px-3 py-2 rounded-md"
                style={{
                  background: 'var(--color-danger-bg, #fff1f1)',
                  color: 'var(--color-danger-ink, #b91c1c)',
                }}
              >
                {err}
              </div>
            )}
          </div>
        </div>

        {/* Footer */}
        <div
          style={{
            display: 'flex', alignItems: 'center', gap: 10,
            padding: '12px 22px',
            borderTop: '1px solid var(--color-divider)',
            background: 'var(--color-card)',
          }}
        >
          <button
            type="button"
            onClick={() => submitFeedback('confirmed')}
            disabled={pending}
            className="btn fb-btn"
            data-state={(feedback === 'confirmed' || feedback === 'true_positive') ? 'confirmed' : undefined}
            style={{ height: 32, padding: '0 12px', fontSize: 12.5 }}
          >
            Confirm
          </button>
          <button
            type="button"
            onClick={() => submitFeedback('false')}
            disabled={pending}
            className="btn fb-btn"
            data-state={feedback === 'false' ? 'rejected' : undefined}
            style={{ height: 32, padding: '0 12px', fontSize: 12.5 }}
          >
            False
          </button>
          {remoteIp && (
            <button
              type="button"
              onClick={() => { onClose?.(); openIpInfo(remoteIp) }}
              className="btn btn-ghost ml-auto"
              style={{ height: 32, padding: '0 12px', fontSize: 12.5 }}
              title={`Open IP details for ${remoteIp}`}
            >
              IP details · {remoteIp}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}

function DSection({ title, children }) {
  return (
    <section>
      <div
        className="text-[10.5px] uppercase tracking-[0.05em] font-semibold mb-2"
        style={{ color: 'var(--color-text-faint)' }}
      >
        {title}
      </div>
      <div
        style={{
          display: 'grid', gridTemplateColumns: '140px 1fr',
          columnGap: 14, rowGap: 6, fontSize: 12.5,
        }}
      >
        {children}
      </div>
    </section>
  )
}

function DKV({ label, value, mono = false, dim = false }) {
  return (
    <>
      <div style={{ color: 'var(--color-text-faint)', fontSize: 11.5 }}>{label}</div>
      <div
        className={mono ? 'mono' : ''}
        style={{
          color: dim ? 'var(--color-text-muted)' : 'var(--color-text)',
          wordBreak: 'break-word',
        }}
      >
        {value ?? '—'}
      </div>
    </>
  )
}
