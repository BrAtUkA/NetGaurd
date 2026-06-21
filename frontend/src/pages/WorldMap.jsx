import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Globe, AlertTriangle, Network, MapPin, Play, Search, X } from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'
import WorldMapView from '../components/Map/WorldMapView'
import { ALPHA2_TO_CENTROID } from '../components/Map/countryCentroids'
import EmptyState from '../components/Empty/EmptyState'
import { useStore } from '../lib/store'
import { useIpContextMenu } from '../components/Context/IpContextMenu'
import { api } from '../lib/api'
import { fmtNum, fmtRelative } from '../lib/format'

// Time-window choices shown above the map. The value is what we pass
// to the backend (n_seconds) — the label is just the chip text.
const WINDOWS = [
  { v: 300,   label: '5m' },
  { v: 900,   label: '15m' },
  { v: 3600,  label: '1h' },
  { v: 21600, label: '6h' },
  { v: 86400, label: '24h' },
]

export default function WorldMapPage() {
  const homeLat = useStore((s) => s.homeLat)
  const homeLon = useStore((s) => s.homeLon)
  const homeLabel = useStore((s) => s.homeLabel)
  const refreshMs = useStore((s) => s.kpiRefreshMs) || 3000
  const navigate = useNavigate()
  const openIpMenu = useIpContextMenu()
  const openIpInfo = useStore((s) => s.openIpInfo)
  const setDemoMode = useStore((s) => s.setDemoMode)
  const highlightedIp = useStore((s) => s.highlightedIp)
  const clearHighlightedIp = useStore((s) => s.clearHighlightedIp)
  // Cluster popover state — populated when the user clicks a stacked
  // dot. Each IP in the cluster gets a row with quick actions.
  const [clusterPopover, setClusterPopover] = useState(null)

  // Clear the highlight on Esc so it doesn't get stuck after the user
  // navigated from a context menu and now wants to interact normally.
  useEffect(() => {
    if (!highlightedIp) return
    const onKey = (e) => { if (e.key === 'Escape') clearHighlightedIp() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [highlightedIp, clearHighlightedIp])

  const [alertsOnly, setAlertsOnly] = useState(false)
  const [direction,  setDirection]  = useState('all')   // 'all' | 'inbound' | 'outbound'
  const [windowSec, setWindowSec] = useState(900)
  // Byte-threshold scrubber. Values are absolute bytes. The slider's
  // range auto-scales to the current pool's max; the threshold the
  // user picked persists across pool changes and just gets clamped
  // when the new max is lower.
  const [bytesMin, setBytesMin] = useState(0)
  // Free-text search. Filters arcs server-side so matches across the
  // entire flow set surface, not just whatever sat in the loaded
  // top-N pool. Two states:
  //   - searchQuery: synchronous, drives the input value
  //   - debouncedQuery: trails by ~250ms, drives the API call
  // That way typing "amazon" issues one request, not six.
  const [searchQuery, setSearchQuery]     = useState('')
  const [debouncedQuery, setDebouncedQuery] = useState('')
  useEffect(() => {
    const id = setTimeout(() => setDebouncedQuery(searchQuery.trim()), 250)
    return () => clearTimeout(id)
  }, [searchQuery])
  const [countries, setCountries] = useState([])
  const [arcs, setArcs] = useState([])
  const [internal, setInternal] = useState({ flows: 0, alerts: 0 })
  const [lastTick, setLastTick] = useState(null)
  const [err, setErr] = useState(null)

  // Wipe stale data the moment the user changes the window / filter so
  // the UI doesn't show the previous result while we re-fetch. Lets
  // the eye see that "the picker did something" before the new data
  // lands ~hundreds of ms later.
  useEffect(() => {
    setCountries([])
    setArcs([])
    setInternal({ flows: 0, alerts: 0 })
  }, [windowSec, alertsOnly, direction, debouncedQuery])

  // Per-IP precision cache. Survives across polling refreshes so we
  // don't re-merge the same IPinfo data every tick. Map keyed by IP.
  const precisionCacheRef = useRef({})

  // Refresh data on a heartbeat. Three calls in parallel; arcs honor
  // the same window the user picked (no internal cap).
  //
  // Progressive enrichment: the initial response arrives with MaxMind
  // coords (fast). We then fire a precision-batch call in the
  // background; when it returns, the arcs whose IPs have IPinfo data
  // get their lat/lon/city upgraded and the map re-renders the
  // corrected positions. Arcs the user has never seen before get
  // enriched only once per backend lifetime thanks to the Mongo cache.
  // Hoisted: the precision-cache merge needs to be reused by the
  // hover-time enrichment callback below, not just by the polling
  // tick. Reads precisionCacheRef.current freshly each call so
  // mid-flight cache additions are picked up.
  //
  // Source-of-truth rule: MaxMind (`r.country`, stamped server-side at
  // insert time) is what the backend filters and groups by — so the
  // frontend must NEVER overwrite the country field with IPinfo's
  // value, or the country drill-down breaks ("filtered to US, seeing
  // India arcs"). When the two providers DISAGREE on country, we also
  // discard IPinfo's lat/lon for that IP: precise coords in a
  // different country than the backend believes the IP is in produces
  // arcs that visually land in the wrong country. IPinfo's
  // city/ASN/AS-name are kept regardless because those are display-
  // only and don't drive any filter.
  const mergePrecision = useCallback((arcRows) => {
    const cache = precisionCacheRef.current
    return arcRows.map((r) => {
      const p = cache[r.dst_ip]
      if (!p) return r
      const countriesAgree = !p.country || !r.country || p.country === r.country
      return {
        ...r,
        // Coords: only upgrade when both providers agree on country.
        latitude:  countriesAgree ? (p.latitude  ?? r.latitude)  : r.latitude,
        longitude: countriesAgree ? (p.longitude ?? r.longitude) : r.longitude,
        // Country: never overwrite — MaxMind is the filter source of truth.
        // city/ASN/AS-name: always take IPinfo when available (display-only).
        city:    p.city    ?? r.city,
        asn:     p.asn     ?? r.asn,
        as_name: p.as_name ?? r.as_name,
      }
    })
  }, [])

  // Hover-time precision callback. WorldMapView calls this when the
  // per-arc IPinfo lookup returns (the same data that flips the
  // tooltip's "precise" badge). We splice it into the cache and
  // immediately re-merge arcs so the visible arc moves to the
  // accurate location at the moment the badge appears.
  //
  // Both the global pool (`arcs`) and the drill-down pool
  // (`drillDownArcs`) need the merge — otherwise clicking a country
  // would snap arcs back to MaxMind coords because drill-down rows
  // bypass the cache. Setting both keeps coords stable across the
  // global ↔ drill-down toggle.
  const onArcPrecisionLookup = useCallback((ip, data) => {
    if (!ip || !data || data.latitude == null || data.longitude == null) return
    const cache = precisionCacheRef.current
    if (cache[ip]) return  // already applied
    cache[ip] = data
    setArcs((cur) => mergePrecision(cur))
    setDrillDownArcs((cur) => cur ? mergePrecision(cur) : cur)
  }, [mergePrecision])

  useEffect(() => {
    let alive = true

    async function tick() {
      try {
        const [dist, ar, intr] = await Promise.all([
          api.agg.geoDistribution(windowSec, alertsOnly, direction),
          // 250 keeps the map snappy. The backend's smart algorithm
          // (top-1 per country, then fill by count) guarantees every
          // country with traffic gets at least one arc even at this
          // size. Drill-down fetches up to 250 more for a single
          // country when the user clicks one.
          // `debouncedQuery` lets the backend do the search filtering
          // so results aren't limited to the pre-loaded pool.
          api.agg.geoArcs(windowSec, 250, alertsOnly, direction, debouncedQuery),
          api.agg.internalTraffic(windowSec),
        ])
        if (!alive) return
        const rawArcs = ar.rows || []
        // Render whatever we have right away (MaxMind + any cached
        // precision we've already accumulated).
        setCountries(dist.rows || [])
        setArcs(mergePrecision(rawArcs))
        setInternal(intr || { flows: 0, alerts: 0 })
        setLastTick(Date.now())
        setErr(null)

        // Kick off a precision pass for IPs we haven't enriched yet.
        // We send the WHOLE pool now (not just top-50): per-IP arcs
        // ARE drawn on the map, and lots of CDN IPs in MaxMind share
        // a country-centroid coord that makes them stack on the same
        // pixel. IPinfo's precise coords pull them apart. The Mongo
        // cache means subsequent ticks pay nothing for repeats; only
        // the first sighting of an IP costs an API call.
        const cache = precisionCacheRef.current
        const missing = []
        for (const r of rawArcs) {
          if (r?.dst_ip && !cache[r.dst_ip]) missing.push(r.dst_ip)
        }
        if (missing.length > 0) {
          try {
            const r = await api.geo.precisionBatch(missing)
            if (!alive) return
            const got = r?.results || {}
            // Update the persistent cache, then re-merge into state.
            // Re-merge BOTH pools so a country drill-down that was
            // opened before the batch returned also picks up the
            // precise coords (no late-arriving "arc jump").
            for (const [ip, data] of Object.entries(got)) {
              cache[ip] = data
            }
            setArcs((cur) => mergePrecision(cur))
            setDrillDownArcs((cur) => cur ? mergePrecision(cur) : cur)
          } catch {
            // Precision pass is best-effort; the map already rendered.
          }
        }
      } catch (e) {
        if (!alive) return
        setErr(String(e?.message || e))
      }
    }
    tick()
    const id = setInterval(tick, Math.max(2000, refreshMs))
    return () => { alive = false; clearInterval(id) }
  }, [windowSec, alertsOnly, direction, refreshMs, debouncedQuery])

  // Header strip totals
  const totals = useMemo(() => {
    const flows = countries.reduce((a, c) => a + (c.count || 0), 0)
    const alerts = countries.reduce((a, c) => a + (c.alert_count || 0), 0)
    return { flows, alerts, countries: countries.length }
  }, [countries])

  // Country filter state — clicking a country tile or arc filters
  // the sidebar AND triggers a drill-down fetch so the map shows
  // *every* endpoint in that country (not just the one or two that
  // made the global top-250 pool).
  const [countryFilter, setCountryFilter] = useState(null)
  const [drillDownArcs, setDrillDownArcs] = useState(null)
  const onCountryClick = (row) => {
    setCountryFilter((prev) => prev?.country === row.country ? null : row)
  }

  // Drill-down fetch: when a country is selected, hit the per-country
  // endpoint to get up to 250 arcs *for that country*. Replaces the
  // arc set the map renders; falls back to the global pool when no
  // country is selected.
  //
  // The fetch flows through the same precision pipeline as the global
  // pool: apply the cached IPinfo coords immediately, then fire a
  // precision-batch for any IPs that aren't in the cache yet. Without
  // this, drill-down arcs would render at their raw MaxMind coords
  // (often country centroids) and only "snap" to precise coords on
  // hover — that's the endpoint-shift the operator was seeing when
  // they clicked a country.
  useEffect(() => {
    if (!countryFilter?.country) {
      setDrillDownArcs(null)
      return
    }
    let alive = true
    ;(async () => {
      try {
        const r = await api.agg.geoArcsByCountry(
          countryFilter.country, windowSec, 250,
          alertsOnly, direction, debouncedQuery,
        )
        if (!alive) return
        const raw = r.rows || []
        setDrillDownArcs(mergePrecision(raw))

        const cache = precisionCacheRef.current
        const missing = []
        for (const x of raw) {
          if (x?.dst_ip && !cache[x.dst_ip]) missing.push(x.dst_ip)
        }
        if (missing.length > 0) {
          try {
            const pr = await api.geo.precisionBatch(missing)
            if (!alive) return
            const got = pr?.results || {}
            for (const [ip, data] of Object.entries(got)) {
              cache[ip] = data
            }
            setDrillDownArcs((cur) => cur ? mergePrecision(cur) : cur)
            setArcs((cur) => mergePrecision(cur))
          } catch { /* best-effort */ }
        }
      } catch {
        if (alive) setDrillDownArcs([])
      }
    })()
    return () => { alive = false }
  }, [countryFilter, windowSec, alertsOnly, direction, debouncedQuery, mergePrecision])

  // What the map actually renders. With no country selected: the
  // global smart pool (top-1/country + fill). With a country selected:
  // the drill-down arcs for that country.
  //
  // Centroid fallback: a few IPs end up with no coords from MaxMind
  // AND no IPinfo precision (anycast that even IPinfo can't pin, or
  // hosts blocked by the API). Without coords they'd silently skip
  // rendering. Falling back to the country centroid makes sure they
  // still appear as arcs — accuracy is country-level but the visual
  // is consistent with "every country has an arc."
  const renderArcs = useMemo(() => {
    const base = countryFilter && drillDownArcs ? drillDownArcs : arcs
    return base.map((a) => {
      if (a.latitude != null && a.longitude != null) return a
      const c = ALPHA2_TO_CENTROID[a.country]
      if (!c) return a
      return { ...a, latitude: c[0], longitude: c[1], _centroid_fallback: true }
    })
  }, [countryFilter, drillDownArcs, arcs])

  // Sidebar still uses the country-aware filtered list. In drill-down
  // mode it just mirrors renderArcs.
  const filteredArcs = useMemo(() => {
    if (countryFilter && drillDownArcs) return drillDownArcs
    if (!countryFilter) return arcs
    return arcs.filter((a) => a.country === countryFilter.country)
  }, [arcs, countryFilter, drillDownArcs])

  // Two byte-max signals:
  //   - poolMax: derived from the loaded 250-arc pool. Cheap, but
  //     can under-report when a heavy-byte IP didn't make the
  //     top-by-count pool.
  //   - globalMax: dedicated lightweight endpoint that returns the
  //     heaviest per-IP byte total across the *entire* matched
  //     window (same filters as geo_arcs). Authoritative.
  // We use globalMax for the scrubber's right end so the slider
  // scale tracks the real dataset. Fall back to poolMax if the
  // global call hasn't returned yet.
  const poolBytesMax = useMemo(() => {
    let m = 0
    for (const a of renderArcs) if ((a.total_bytes || 0) > m) m = a.total_bytes
    return m
  }, [renderArcs])
  const [globalBytesMax, setGlobalBytesMax] = useState(0)
  useEffect(() => {
    let alive = true
    api.agg
      .maxBytesPerIp(
        windowSec, alertsOnly, direction, debouncedQuery,
        countryFilter?.country || '',
      )
      .then((r) => { if (alive) setGlobalBytesMax(Number(r?.max_bytes) || 0) })
      .catch(() => { /* keep stale value */ })
    return () => { alive = false }
  }, [windowSec, alertsOnly, direction, debouncedQuery, countryFilter])

  const bytesMax = Math.max(globalBytesMax, poolBytesMax)
  const effBytesMin = Math.min(bytesMin, bytesMax)

  // Bytes-filtered views drive both the map and the sidebar so the
  // numbers always agree.
  const renderArcsBytes = useMemo(() => {
    if (effBytesMin <= 0) return renderArcs
    return renderArcs.filter((a) => (a.total_bytes || 0) >= effBytesMin)
  }, [renderArcs, effBytesMin])
  const filteredArcsBytes = useMemo(() => {
    if (effBytesMin <= 0) return filteredArcs
    return filteredArcs.filter((a) => (a.total_bytes || 0) >= effBytesMin)
  }, [filteredArcs, effBytesMin])

  // Server-side search is already in effect by the time `arcs` lands,
  // so these final views just forward the byte-filtered set.
  const renderArcsSearched   = renderArcsBytes
  const filteredArcsSearched = filteredArcsBytes

  // Click on a per-IP arc → forensics for that endpoint.
  const onArcClick = (a) => {
    if (a?.dst_ip) navigate(`/forensics/${a.dst_ip}`)
  }

  return (
    <div className="h-full flex flex-col min-h-0 overflow-hidden">
      {/* Header */}
      <div
        className="flex items-center gap-4 px-4 py-3 shrink-0"
        style={{ borderBottom: '1px solid var(--color-divider)' }}
      >
        <div className="flex items-center gap-2">
          <Globe size={16} strokeWidth={1.7} style={{ color: 'var(--color-text-muted)' }} />
          <span className="text-[14px] font-semibold">World traffic</span>
        </div>

        <div className="w-px h-5" style={{ background: 'var(--color-border)' }} />

        {/* alerts-only toggle */}
        <div
          className="inline-flex rounded-full p-[2px] gap-[2px]"
          style={{ background: 'var(--color-card-2)', border: '1px solid var(--color-border)' }}
        >
          {[{ id: false, label: 'All flows' }, { id: true, label: 'Alerts only' }].map((m) => {
            const active = alertsOnly === m.id
            return (
              <button
                key={String(m.id)}
                onClick={() => setAlertsOnly(m.id)}
                className="h-6 px-2.5 text-[11px] font-medium rounded-full"
                style={{
                  background: active ? 'var(--color-card)' : 'transparent',
                  color: active ? 'var(--color-text)' : 'var(--color-text-muted)',
                  boxShadow: active ? 'var(--sh-xs)' : 'none',
                  border: 'none', cursor: 'pointer',
                }}
              >
                {m.label}
              </button>
            )
          })}
        </div>

        {/* direction toggle: inbound / outbound / all */}
        <div
          className="inline-flex rounded-full p-[2px] gap-[2px]"
          style={{ background: 'var(--color-card-2)', border: '1px solid var(--color-border)' }}
          title="Filter arcs by direction"
        >
          {[
            { id: 'all',      label: 'Both'      },
            { id: 'inbound',  label: 'Inbound'   },
            { id: 'outbound', label: 'Outbound'  },
          ].map((m) => {
            const active = direction === m.id
            return (
              <button
                key={m.id}
                onClick={() => setDirection(m.id)}
                className="h-6 px-2.5 text-[11px] font-medium rounded-full"
                style={{
                  background: active ? 'var(--color-card)' : 'transparent',
                  color: active ? 'var(--color-text)' : 'var(--color-text-muted)',
                  boxShadow: active ? 'var(--sh-xs)' : 'none',
                  border: 'none', cursor: 'pointer',
                }}
              >
                {m.label}
              </button>
            )
          })}
        </div>

        {/* time-window picker */}
        <div
          className="inline-flex rounded-full p-[2px] gap-[2px]"
          style={{ background: 'var(--color-card-2)', border: '1px solid var(--color-border)' }}
        >
          {WINDOWS.map((w) => {
            const active = windowSec === w.v
            return (
              <button
                key={w.v}
                onClick={() => setWindowSec(w.v)}
                className="h-6 px-2 text-[11px] font-medium rounded-full"
                style={{
                  background: active ? 'var(--color-card)' : 'transparent',
                  color: active ? 'var(--color-text)' : 'var(--color-text-muted)',
                  boxShadow: active ? 'var(--sh-xs)' : 'none',
                  border: 'none', cursor: 'pointer',
                }}
              >
                {w.label}
              </button>
            )
          })}
        </div>

        {/* Country filter chip — shown only while a country is selected */}
        {countryFilter && (
          <button
            type="button"
            onClick={() => setCountryFilter(null)}
            className="inline-flex items-center gap-1.5 h-6 px-2.5 rounded-full text-[11px] font-medium"
            style={{
              background: 'var(--color-accent-soft)',
              color: 'var(--color-accent-ink)',
              border: '1px solid var(--color-accent)',
              cursor: 'pointer',
            }}
            title="Click to clear country filter"
          >
            <span>{countryFilter.country_name || countryFilter.country}</span>
            <span style={{ fontSize: 10, opacity: 0.7 }}>✕</span>
          </button>
        )}

        {/* Free-text search — IP / IP-prefix / AS-name / country.
            Reuses the .search-input class for the box itself; the
            kbd hint is a smaller inline span instead of .si-kbd so
            it fits the compact toolbar without dominating the input.
            data-shortcut hooks the global `/` shortcut. */}
        <label
          className="search-input ml-auto"
          style={{ width: 360, height: 30 }}
        >
          <span className="si-icon"><Search size={13} strokeWidth={1.7} /></span>
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search 142.251 · cloudflare · US..."
            data-shortcut="search"
          />
          {searchQuery ? (
            <button
              className="si-clear"
              type="button"
              onClick={() => setSearchQuery('')}
              aria-label="clear search"
            >
              <X size={11} strokeWidth={2} />
            </button>
          ) : (
            <span
              className="mono"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center',
                height: 16,
                minWidth: 14,
                padding: '0 5px',
                marginRight: 6,
                fontSize: 9.5,
                fontWeight: 500,
                color: 'var(--color-text-faint)',
                background: 'var(--color-card-2)',
                border: '1px solid var(--color-border)',
                borderRadius: 4,
                letterSpacing: 0,
                flexShrink: 0,
              }}
            >
              /
            </span>
          )}
        </label>

        {/* Right side: totals + last update */}
        <div className="flex items-center gap-5 text-[11.5px]" style={{ color: 'var(--color-text-muted)' }}>
          <span><span className="mono font-semibold" style={{ color: 'var(--color-text)' }}>{fmtNum(totals.flows)}</span> flows</span>
          <span><span className="mono font-semibold" style={{ color: 'var(--color-text)' }}>{fmtNum(totals.alerts)}</span> alerts</span>
          <span><span className="mono font-semibold" style={{ color: 'var(--color-text)' }}>{totals.countries}</span> countries</span>
          {lastTick && (
            <span style={{ color: 'var(--color-text-faint)' }}>
              · refreshed {fmtRelative(lastTick)}
            </span>
          )}
        </div>
      </div>

      {/* Byte-threshold scrubber — sits below the main toolbar so it
          gets its own breathing room. Pool max auto-scales; the
          user's threshold is shown in a human-readable unit. */}
      <BytesScrubber
        value={bytesMin}
        onChange={setBytesMin}
        max={bytesMax}
        visible={renderArcsSearched.length}
        total={renderArcs.length}
      />

      {/* Body — grid layout, map fills available vertical space */}
      <div
        className="flex-1 min-h-0 grid gap-3 p-4 overflow-hidden"
        style={{ gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 340px)' }}
      >
        {/* Map column */}
        <div className="min-h-0 min-w-0 flex flex-col gap-3 overflow-hidden">
          <div className="flex-1 min-h-0" style={{ position: 'relative' }}>
            <WorldMapView
              countries={countries}
              arcs={renderArcsSearched}
              homeLat={homeLat}
              homeLon={homeLon}
              homeLabel={homeLabel}
              alertsOnly={alertsOnly}
              height="100%"
              onArcClick={onArcClick}
              onArcContextMenu={(e, a) => openIpMenu(e, a.dst_ip)}
              onCountryClick={onCountryClick}
              highlightedIp={highlightedIp}
              onMapBackgroundClick={() => {
                clearHighlightedIp()
                setClusterPopover(null)
              }}
              onClusterOpen={setClusterPopover}
              onPrecisionLookup={onArcPrecisionLookup}
            />
            {highlightedIp && (
              <div
                style={{
                  position: 'absolute', top: 16, left: '50%', transform: 'translateX(-50%)',
                  display: 'inline-flex', alignItems: 'center', gap: 10,
                  padding: '6px 12px',
                  background: 'var(--color-card)',
                  border: '1px solid var(--color-border)',
                  borderRadius: 999,
                  boxShadow: 'var(--sh-sm)',
                  fontSize: 11.5,
                  color: 'var(--color-text-muted)',
                  zIndex: 30,
                }}
              >
                <span>Highlighting</span>
                <span className="mono" style={{ fontWeight: 600, color: 'var(--color-text)' }}>
                  {highlightedIp}
                </span>
                <button
                  type="button"
                  onClick={clearHighlightedIp}
                  className="btn btn-ghost"
                  style={{ height: 22, padding: '0 8px', fontSize: 11 }}
                  title="Clear highlight (Esc)"
                >
                  Clear
                </button>
              </div>
            )}
            {clusterPopover && (
              <ClusterPopover
                arcs={clusterPopover.arcs}
                mouse={clusterPopover.mouse}
                onClose={() => setClusterPopover(null)}
                onPickIp={(ip) => {
                  setClusterPopover(null)
                  openIpInfo(ip)
                }}
              />
            )}
          </div>

          {/* Internal-traffic strip */}
          <div
            className="card flex items-center gap-3 px-4 py-3 shrink-0"
            style={{ background: 'var(--color-card)' }}
          >
            <MapPin size={14} strokeWidth={1.7} style={{ color: 'var(--color-text-faint)' }} />
            <span className="text-[12px]" style={{ color: 'var(--color-text-muted)' }}>
              Internal / LAN traffic (no geographic coordinates):
            </span>
            <span className="mono text-[12px] font-semibold" style={{ color: 'var(--color-text)' }}>
              {fmtNum(internal.flows)} flows
            </span>
            <span className="text-[12px]" style={{ color: 'var(--color-text-faint)' }}>·</span>
            <span className="mono text-[12px] font-semibold" style={{ color: internal.alerts > 0 ? 'var(--color-crit-ink, #b91c1c)' : 'var(--color-text)' }}>
              {fmtNum(internal.alerts)} alerts
            </span>
            <span className="ml-auto text-[11px]" style={{ color: 'var(--color-text-faint)' }}>
              pinned to {homeLabel}
            </span>
          </div>

          {err && (
            <div
              className="text-[11.5px] px-3 py-2 rounded-md shrink-0"
              style={{ background: 'var(--color-danger-bg, #fff1f1)', color: 'var(--color-danger-ink, #b91c1c)' }}
            >
              {err}
            </div>
          )}
        </div>

        {/* Sidebar — top countries + recent endpoints */}
        <div className="min-h-0 min-w-0 flex flex-col gap-3 overflow-hidden">
          {/* Top countries */}
          <div className="card flex flex-col min-h-0 flex-1" style={{ background: 'var(--color-card)' }}>
            <div className="card-hd" style={{ paddingBottom: 10 }}>
              <span className="card-hd-title">Top countries</span>
              <span className="card-hd-meta mono">{countries.length}</span>
            </div>
            <div className="flex-1 min-h-0 overflow-y-auto">
              {countries.length === 0 ? (
                <EmptyState
                  icon={Globe}
                  title="No external traffic"
                  hint={alertsOnly
                    ? 'No alerts in this window. Try the all-flows toggle, or run a replay scenario.'
                    : 'Nothing public to plot here yet. Capture may be idle, or the window may be too narrow.'}
                  action={alertsOnly
                    ? null
                    : { label: 'Open Demo mode', icon: Play, onClick: () => setDemoMode(true) }}
                  size="small"
                />
              ) : countries.slice(0, 20).map((c) => (
                <div
                  key={c.country}
                  className="flex items-center justify-between px-4 py-2"
                  style={{
                    borderBottom: '1px solid var(--color-divider)',
                    background: countryFilter?.country === c.country ? 'var(--color-accent-soft)' : 'transparent',
                    cursor: 'pointer',
                  }}
                  onClick={() => onCountryClick(c)}
                  onMouseEnter={(e) => {
                    if (countryFilter?.country !== c.country)
                      e.currentTarget.style.background = 'var(--color-hover)'
                  }}
                  onMouseLeave={(e) => {
                    if (countryFilter?.country !== c.country)
                      e.currentTarget.style.background = 'transparent'
                  }}
                  title="Click to filter arcs to this country"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="mono text-[11.5px] font-semibold" style={{ color: 'var(--color-text-muted)' }}>{c.country}</span>
                    <span className="text-[12px] truncate" style={{ color: 'var(--color-text)' }}>{c.country_name || '—'}</span>
                  </div>
                  <div className="flex items-center gap-3 mono text-[11.5px]" style={{ color: 'var(--color-text-muted)' }}>
                    <span>{fmtNum(c.count)}</span>
                    {c.alert_count > 0 && (
                      <span
                        className="inline-flex items-center gap-1 px-1.5 py-[1px] rounded-md"
                        style={{
                          background: 'var(--color-crit-bg, #fef2f2)',
                          color: 'var(--color-crit-ink, #b91c1c)',
                          fontSize: 10.5, fontWeight: 600,
                        }}
                      >
                        <AlertTriangle size={9} strokeWidth={2} />
                        {fmtNum(c.alert_count)}
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Recent endpoints list */}
          <div className="card flex flex-col min-h-0 flex-1" style={{ background: 'var(--color-card)' }}>
            <div className="card-hd" style={{ paddingBottom: 10 }}>
              <span className="card-hd-title">
                {alertsOnly ? 'Alerting endpoints' : 'Top remote endpoints'}
              </span>
              <span className="card-hd-meta mono">{filteredArcsSearched.length}</span>
            </div>
            <div className="flex-1 min-h-0 overflow-y-auto">
              {filteredArcsSearched.length === 0 ? (
                <EmptyState
                  icon={Network}
                  title={countryFilter ? 'Nothing in this country' : 'No recent endpoints'}
                  hint={countryFilter
                    ? `No flows to ${countryFilter.country_name || countryFilter.country} in this window.`
                    : 'Endpoints appear once a flow has been observed.'}
                  size="small"
                />
              ) : filteredArcsSearched.slice(0, 30).map((a) => (
                <Link
                  key={a.dst_ip}
                  to={`/forensics/${a.dst_ip}`}
                  onContextMenu={(e) => openIpMenu(e, a.dst_ip)}
                  style={{ textDecoration: 'none' }}
                >
                  <div
                    className="flex items-center justify-between px-4 py-2"
                    style={{ borderBottom: '1px solid var(--color-divider)', cursor: 'pointer' }}
                    onMouseEnter={(e) => e.currentTarget.style.background = 'var(--color-hover)'}
                    onMouseLeave={(e) => e.currentTarget.style.background = 'transparent'}
                    onContextMenu={(e) => openIpMenu(e, a.dst_ip)}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      {a.last_is_alert ? (
                        <AlertTriangle size={11} strokeWidth={2} style={{ color: 'var(--color-crit-ink, #b91c1c)' }} />
                      ) : (
                        <Network size={11} strokeWidth={1.6} style={{ color: 'var(--color-text-faint)' }} />
                      )}
                      <div className="min-w-0">
                        <div className="mono text-[11.5px] truncate" style={{ color: 'var(--color-text)' }}>
                          {a.dst_ip}
                        </div>
                        <div className="text-[10.5px]" style={{ color: 'var(--color-text-faint)' }}>
                          {[a.city, a.country_name].filter(Boolean).join(', ') || a.country || 'unknown'}
                          {a.count > 1 && ` · ${fmtNum(a.count)} flows`}
                        </div>
                      </div>
                    </div>
                    <div className="mono text-[10.5px]" style={{ color: 'var(--color-text-faint)' }}>
                      {fmtRelative(a.last_seen ? new Date(a.last_seen).getTime() : null)}
                    </div>
                  </div>
                </Link>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

// Byte-threshold scrubber strip. Sits below the toolbar with a fixed
// height (avoiding the height shift you'd get if the Reset button
// appeared/disappeared) and a hand-built track + thumb that matches
// the dashboard theme. Log-mapped so small thresholds aren't crammed
// against the left.
function BytesScrubber({ value, onChange, max, visible, total }) {
  const usable = max > 1024
  const logMax = usable ? Math.log(1 + max) : 1
  // Slider position in [0, 1] derived from the byte value.
  const pos = !usable
    ? 0
    : Math.log(1 + Math.min(value, max)) / logMax

  const setFromPos = (p) => {
    if (!usable) return
    const clamped = Math.max(0, Math.min(1, p))
    const v = Math.expm1(clamped * logMax)
    onChange(Math.round(v))
  }

  return (
    <div
      className="flex items-center gap-3 px-4 shrink-0"
      style={{
        height: 44,                            // fixed → no layout shift
        borderBottom: '1px solid var(--color-divider)',
        background: 'var(--color-card-2)',
      }}
    >
      <span
        className="text-[11px] uppercase tracking-[0.05em] font-semibold"
        style={{ color: 'var(--color-text-faint)', minWidth: 78 }}
      >
        Min bytes
      </span>

      <Slider
        pos={pos}
        onChange={setFromPos}
        disabled={!usable}
      />

      <span
        className="mono text-[11.5px] font-semibold"
        style={{ color: 'var(--color-text)', minWidth: 88, textAlign: 'right' }}
      >
        {value > 0 ? '≥ ' + fmtBytesShort(value) : 'no min'}
      </span>
      <span
        className="text-[11px]"
        style={{ color: 'var(--color-text-faint)', minWidth: 124, textAlign: 'right' }}
      >
        showing <span className="mono" style={{ color: 'var(--color-text-muted)' }}>{visible}</span>
        {' / '}
        <span className="mono" style={{ color: 'var(--color-text-muted)' }}>{total}</span>
      </span>

      {/* Always render the Reset button so the row height never
          changes. Disabled + invisible when there's nothing to clear. */}
      <button
        type="button"
        onClick={() => onChange(0)}
        disabled={value <= 0}
        className="btn btn-ghost"
        style={{
          height: 24, padding: '0 10px', fontSize: 11,
          visibility: value > 0 ? 'visible' : 'hidden',
          pointerEvents: value > 0 ? 'auto' : 'none',
        }}
        title="Clear byte threshold"
      >
        Reset
      </button>
    </div>
  )
}

// Custom track + thumb slider. Position is a fraction in [0, 1] so
// the caller can apply any scale (we use log scale for bytes). Built
// from divs so it can be styled to the theme; native <input range>
// styling differs across engines and never quite matches anyway.
function Slider({ pos, onChange, disabled = false }) {
  const trackRef = useRef(null)
  const [dragging, setDragging] = useState(false)
  const [hovering, setHovering] = useState(false)

  const fromClientX = useCallback((clientX) => {
    const el = trackRef.current
    if (!el) return 0
    const rect = el.getBoundingClientRect()
    return (clientX - rect.left) / rect.width
  }, [])

  // Drag handling via window-level pointer events so the mouse can
  // leave the track horizontally while dragging without the thumb
  // sticking. Setting pointer capture on the thumb would also work
  // but this composes better when the click lands on the track.
  useEffect(() => {
    if (!dragging) return
    const onMove = (e) => onChange(fromClientX(e.clientX))
    const onUp   = () => setDragging(false)
    window.addEventListener('pointermove', onMove)
    window.addEventListener('pointerup',   onUp)
    return () => {
      window.removeEventListener('pointermove', onMove)
      window.removeEventListener('pointerup',   onUp)
    }
  }, [dragging, onChange, fromClientX])

  const fillPct = Math.max(0, Math.min(1, pos)) * 100
  const showFocus = dragging || hovering

  return (
    <div
      ref={trackRef}
      onPointerDown={(e) => {
        if (disabled) return
        // Jump the thumb to the click position immediately, then arm drag.
        onChange(fromClientX(e.clientX))
        setDragging(true)
      }}
      onPointerEnter={() => setHovering(true)}
      onPointerLeave={() => setHovering(false)}
      role="slider"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={Math.round(fillPct)}
      tabIndex={disabled ? -1 : 0}
      onKeyDown={(e) => {
        if (disabled) return
        if (e.key === 'ArrowLeft')  { e.preventDefault(); onChange(Math.max(0, pos - 0.01)) }
        if (e.key === 'ArrowRight') { e.preventDefault(); onChange(Math.min(1, pos + 0.01)) }
        if (e.key === 'Home')       { e.preventDefault(); onChange(0) }
        if (e.key === 'End')        { e.preventDefault(); onChange(1) }
      }}
      style={{
        flex: 1,
        height: 24,
        display: 'flex',
        alignItems: 'center',
        position: 'relative',
        cursor: disabled ? 'not-allowed' : 'pointer',
        opacity: disabled ? 0.4 : 1,
        outline: 'none',
        touchAction: 'none',
      }}
    >
      {/* Track */}
      <div
        style={{
          position: 'relative',
          width: '100%',
          height: 5,
          borderRadius: 999,
          background: 'var(--color-border)',
        }}
      >
        {/* Filled portion — accent gradient */}
        <div
          style={{
            position: 'absolute',
            left: 0, top: 0, bottom: 0,
            width: `${fillPct}%`,
            borderRadius: 999,
            background: 'var(--color-accent)',
            transition: dragging ? 'none' : 'width 120ms ease',
          }}
        />
        {/* Thumb */}
        <div
          style={{
            position: 'absolute',
            left: `${fillPct}%`,
            top: '50%',
            transform: 'translate(-50%, -50%)',
            width: 14,
            height: 14,
            borderRadius: 999,
            background: 'var(--color-card)',
            border: '2px solid var(--color-accent)',
            boxShadow: showFocus
              ? '0 0 0 4px var(--color-accent-soft), var(--sh-xs)'
              : 'var(--sh-xs)',
            transition: dragging
              ? 'box-shadow 140ms ease'
              : 'box-shadow 140ms ease, left 120ms ease',
            pointerEvents: 'none',
          }}
        />
      </div>
    </div>
  )
}

// Compact byte formatter — picks the largest sensible unit. Differs
// from fmtBytes only in that it uses no decimal for tiny values so
// the slider readout stays terse.
function fmtBytesShort(n) {
  if (n == null) return '—'
  if (n >= 1024 ** 3) return (n / 1024 ** 3).toFixed(2) + ' GB'
  if (n >= 1024 ** 2) return (n / 1024 ** 2).toFixed(2) + ' MB'
  if (n >= 1024) return (n / 1024).toFixed(0) + ' KB'
  return n + ' B'
}

// Unicode regional-indicator flag for an alpha-2 country code. Returns
// '' when the input isn't usable so the caller can simply concatenate.
// The two code points are A..Z mapped to U+1F1E6..U+1F1FF; rendering
// quality depends on the host OS's emoji font (Win11's Segoe UI Emoji
// renders them as proper flags).
function flagEmoji(alpha2) {
  if (!alpha2 || alpha2.length !== 2) return ''
  const A = 0x1f1e6
  const up = alpha2.toUpperCase()
  const c0 = up.charCodeAt(0), c1 = up.charCodeAt(1)
  if (c0 < 65 || c0 > 90 || c1 < 65 || c1 > 90) return ''
  return String.fromCodePoint(A + c0 - 65) + String.fromCodePoint(A + c1 - 65)
}

// Popover listing every IP at a stacked cluster point. Opens when the
// user clicks a +N dot on the map. Header shows the country (with
// flag + alpha-2) and a one-line summary (flows total, alerting
// count) so the operator immediately knows where this stack lives.
// Each row: IP, AS / city, flow count, plus an alert chip when that
// endpoint's last flow was an alert. Clicking a row opens the global
// IpInfoModal for that specific IP. Closes on Esc, outside click, or
// row click.
function ClusterPopover({ arcs, mouse, onClose, onPickIp }) {
  const ref = useRef(null)
  // Position the popover near the mouse but clamp inside the map
  // container so it never spills off-screen.
  const offset = 12
  const POP_W = 300
  const POP_H_EST = Math.min(420, 90 + arcs.length * 46)

  // Aggregate header info from the cluster contents. Country / city
  // come from the first arc that has them (same coord, so they
  // should agree). Totals roll up every arc.
  const header = useMemo(() => {
    let country = '', countryName = '', city = ''
    let totalFlows = 0, alertingCount = 0
    for (const a of arcs) {
      if (!country && a.country) country = a.country
      if (!countryName && a.country_name) countryName = a.country_name
      if (!city && a.city) city = a.city
      totalFlows += a.count || 0
      if (a.last_is_alert) alertingCount += 1
    }
    return { country, countryName, city, totalFlows, alertingCount }
  }, [arcs])

  // Position is computed in a useLayoutEffect that runs synchronously
  // after the ref attaches but BEFORE the browser paints. That way
  // we never flash at a wrong (default-fallback) position and then
  // jump to the correct one — the user sees only the final placement.
  const [pos, setPos] = useState(null)

  useLayoutEffect(() => {
    const container = ref.current?.parentElement
    const rect = container?.getBoundingClientRect()
    const w = rect?.width  ?? window.innerWidth
    const h = rect?.height ?? window.innerHeight
    let left = mouse.x + offset
    let top  = mouse.y + offset
    if (left + POP_W > w - 8)     left = Math.max(8, mouse.x - POP_W - offset)
    if (top  + POP_H_EST > h - 8) top  = Math.max(8, h - POP_H_EST - 8)
    setPos({ left, top })
  }, [mouse.x, mouse.y, arcs.length])

  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') onClose?.() }
    const onDown = (e) => {
      if (ref.current && !ref.current.contains(e.target)) onClose?.()
    }
    window.addEventListener('keydown', onKey)
    // capture so it beats other handlers
    window.addEventListener('mousedown', onDown, true)
    return () => {
      window.removeEventListener('keydown', onKey)
      window.removeEventListener('mousedown', onDown, true)
    }
  }, [onClose])

  return (
    <div
      ref={ref}
      style={{
        position: 'absolute',
        left: pos?.left ?? 0,
        top:  pos?.top  ?? 0,
        width: POP_W,
        maxHeight: 360,
        background: 'var(--color-bg)',
        border: '1px solid var(--color-border)',
        borderRadius: 10,
        boxShadow: '0 0 0 1px var(--color-border), 0 12px 40px -8px rgba(0,0,0,0.45)',
        zIndex: 60,
        display: 'flex',
        flexDirection: 'column',
        overflow: 'hidden',
        // Hidden until useLayoutEffect resolves the real position.
        visibility: pos ? 'visible' : 'hidden',
      }}
    >
      {/* Header — country flag + name + alpha-2, then a summary line
          (endpoint count, total flows, alerting count) and a close X. */}
      <div
        style={{
          display: 'flex', flexDirection: 'column', gap: 4,
          padding: '10px 12px 8px 12px',
          borderBottom: '1px solid var(--color-divider)',
          background: 'var(--color-card)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {header.country && (
            <span
              style={{ fontSize: 16, lineHeight: 1, flexShrink: 0 }}
              aria-hidden="true"
            >
              {flagEmoji(header.country) || '🌐'}
            </span>
          )}
          <div style={{ flex: 1, minWidth: 0 }}>
            <div
              className="text-[12.5px] font-semibold truncate"
              style={{ color: 'var(--color-text)' }}
            >
              {header.countryName || header.country || 'Unknown country'}
            </div>
            <div
              className="text-[10.5px] truncate"
              style={{ color: 'var(--color-text-faint)' }}
            >
              {header.city
                ? <>{header.city}<span style={{ opacity: 0.5 }}> · </span><span className="mono">{header.country}</span></>
                : <span className="mono">{header.country || '—'}</span>}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            style={{
              width: 20, height: 20,
              display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
              background: 'transparent', border: 'none',
              color: 'var(--color-text-faint)',
              cursor: 'pointer', padding: 0,
              flexShrink: 0,
            }}
          >
            <X size={12} strokeWidth={2} />
          </button>
        </div>
        <div
          className="text-[11px]"
          style={{
            display: 'flex', alignItems: 'center', gap: 8,
            color: 'var(--color-text-muted)',
          }}
        >
          <span>
            <span className="mono font-semibold" style={{ color: 'var(--color-text)' }}>
              {arcs.length}
            </span>{' '}endpoints
          </span>
          <span style={{ color: 'var(--color-text-faint)' }}>·</span>
          <span>
            <span className="mono font-semibold" style={{ color: 'var(--color-text)' }}>
              {fmtNum(header.totalFlows)}
            </span>{' '}flows
          </span>
          {header.alertingCount > 0 && (
            <>
              <span style={{ color: 'var(--color-text-faint)' }}>·</span>
              <span
                className="inline-flex items-center gap-1 px-1.5 py-[1px] rounded-md"
                style={{
                  background: 'var(--color-crit-bg, #fef2f2)',
                  color: 'var(--color-crit-ink, #b91c1c)',
                  fontSize: 10.5, fontWeight: 600,
                }}
              >
                <AlertTriangle size={9} strokeWidth={2} />
                {header.alertingCount} alerting
              </span>
            </>
          )}
        </div>
      </div>

      {/* Row list — IP + secondary line (AS / city) + alert chip +
          flow count. Sorted by count desc upstream. */}
      <div style={{ overflowY: 'auto', maxHeight: 340 }}>
        {arcs.map((a) => {
          const secondary = a.as_name
            || [a.city, a.country_name || a.country].filter(Boolean).join(', ')
            || 'unknown network'
          return (
            <button
              key={a.dst_ip}
              type="button"
              onClick={() => onPickIp(a.dst_ip)}
              style={{
                width: '100%',
                display: 'flex', alignItems: 'center', gap: 10,
                padding: '8px 12px',
                background: 'transparent',
                border: 'none',
                borderBottom: '1px solid var(--color-divider)',
                cursor: 'pointer',
                textAlign: 'left',
              }}
              onMouseEnter={(e) => e.currentTarget.style.background = 'var(--color-hover)'}
              onMouseLeave={(e) => e.currentTarget.style.background = 'transparent'}
              title={`Show details for ${a.dst_ip}`}
            >
              {a.last_is_alert ? (
                <AlertTriangle
                  size={12}
                  strokeWidth={2}
                  style={{ color: 'var(--color-crit-ink, #b91c1c)', flexShrink: 0 }}
                />
              ) : (
                <Network
                  size={12}
                  strokeWidth={1.6}
                  style={{ color: 'var(--color-text-faint)', flexShrink: 0 }}
                />
              )}
              <div style={{ flex: 1, minWidth: 0 }}>
                <div
                  className="mono text-[11.5px] truncate"
                  style={{
                    color: 'var(--color-text)',
                    fontWeight: a.last_is_alert ? 600 : 500,
                  }}
                >
                  {a.dst_ip}
                </div>
                <div
                  className="text-[10.5px] truncate"
                  style={{ color: 'var(--color-text-faint)' }}
                >
                  {secondary}
                </div>
              </div>
              <div
                className="mono text-[10.5px]"
                style={{
                  color: 'var(--color-text-muted)',
                  flexShrink: 0,
                  textAlign: 'right',
                  minWidth: 36,
                }}
              >
                {fmtNum(a.count || 0)}
              </div>
            </button>
          )
        })}
      </div>
    </div>
  )
}
