import { useMemo, useState, useCallback, useRef, useEffect } from 'react'
import {
  ComposableMap, Geographies, Geography, Marker, ZoomableGroup,
} from 'react-simple-maps'
import { Plus, Minus, Maximize2 } from 'lucide-react'
import { geoEqualEarth } from 'd3-geo'
import { scaleSequential } from 'd3-scale'
import { interpolateOranges } from 'd3-scale-chromatic'
import { api } from '../../lib/api'

// World atlas TopoJSON is served from /public so vite copies it 1:1.
const WORLD_ATLAS = '/world-atlas.json'

// Numeric country code in the TopoJSON (ISO 3166-1 numeric) → alpha-2.
const NUMERIC_TO_ALPHA2 = {
  '004':'AF','008':'AL','012':'DZ','020':'AD','024':'AO','028':'AG','031':'AZ','032':'AR','036':'AU','040':'AT',
  '044':'BS','048':'BH','050':'BD','051':'AM','052':'BB','056':'BE','060':'BM','064':'BT','068':'BO','070':'BA',
  '072':'BW','076':'BR','084':'BZ','090':'SB','096':'BN','100':'BG','104':'MM','108':'BI','112':'BY','116':'KH',
  '120':'CM','124':'CA','132':'CV','140':'CF','144':'LK','148':'TD','152':'CL','156':'CN','158':'TW','170':'CO',
  '174':'KM','178':'CG','180':'CD','188':'CR','191':'HR','192':'CU','196':'CY','203':'CZ','204':'BJ','208':'DK',
  '212':'DM','214':'DO','218':'EC','222':'SV','226':'GQ','231':'ET','232':'ER','233':'EE','242':'FJ','246':'FI',
  '250':'FR','258':'PF','262':'DJ','266':'GA','268':'GE','270':'GM','275':'PS','276':'DE','288':'GH','296':'KI',
  '300':'GR','308':'GD','316':'GU','320':'GT','324':'GN','328':'GY','332':'HT','340':'HN','344':'HK','348':'HU',
  '352':'IS','356':'IN','360':'ID','364':'IR','368':'IQ','372':'IE','376':'IL','380':'IT','384':'CI','388':'JM',
  '392':'JP','398':'KZ','400':'JO','404':'KE','408':'KP','410':'KR','414':'KW','417':'KG','418':'LA','422':'LB',
  '426':'LS','428':'LV','430':'LR','434':'LY','438':'LI','440':'LT','442':'LU','450':'MG','454':'MW','458':'MY',
  '462':'MV','466':'ML','470':'MT','478':'MR','480':'MU','484':'MX','492':'MC','496':'MN','498':'MD','499':'ME',
  '504':'MA','508':'MZ','512':'OM','516':'NA','520':'NR','524':'NP','528':'NL','540':'NC','548':'VU','554':'NZ',
  '558':'NI','562':'NE','566':'NG','578':'NO','586':'PK','591':'PA','598':'PG','600':'PY','604':'PE','608':'PH',
  '616':'PL','620':'PT','624':'GW','626':'TL','630':'PR','634':'QA','642':'RO','643':'RU','646':'RW','662':'LC',
  '670':'VC','678':'ST','682':'SA','686':'SN','688':'RS','690':'SC','694':'SL','702':'SG','703':'SK','704':'VN',
  '705':'SI','706':'SO','710':'ZA','716':'ZW','724':'ES','728':'SS','729':'SD','740':'SR','748':'SZ','752':'SE',
  '756':'CH','760':'SY','762':'TJ','764':'TH','768':'TG','776':'TO','780':'TT','784':'AE','788':'TN','792':'TR',
  '795':'TM','798':'TV','800':'UG','804':'UA','807':'MK','818':'EG','826':'GB','834':'TZ','840':'US','854':'BF',
  '858':'UY','860':'UZ','862':'VE','882':'WS','887':'YE','894':'ZM',
}

function geoToAlpha2(geo) {
  const raw = geo.id ?? geo.properties?.iso_a2
  if (!raw) return null
  if (/^[A-Z]{2}$/.test(String(raw))) return String(raw)
  const padded = String(raw).padStart(3, '0')
  return NUMERIC_TO_ALPHA2[padded] || null
}

// react-simple-maps' ZoomableGroup clamps via min/max. The world atlas
// is 110m resolution so anything past ~30× will look pixellated at the
// polygon edges — but several testing rounds suggested users want the
// ability to zoom into a single city even with the soft borders, so
// the ceiling is generous here.
const ZOOM_MIN = 1
const ZOOM_MAX = 32
const ZOOM_STEP = 1.7

// SVG canvas dimensions — must match what we pass to ComposableMap.
const MAP_W = 980
const MAP_H = 520
// d3-geo projection mirroring the ComposableMap config below. We use this
// to compute arc endpoints in projected screen space so we can render
// proper curved Bezier paths instead of straight chord lines.
const PROJECTION = geoEqualEarth()
  .scale(175)
  .translate([MAP_W / 2, MAP_H / 2])

// Quadratic-Bezier arc from (x1,y1) to (x2,y2) that bows toward the
// upper half of the screen. Pure SVG — works at any zoom because we
// render inside the ZoomableGroup so the transform handles scaling.
function arcPath(x1, y1, x2, y2, archFactor = 0.28) {
  const dx = x2 - x1, dy = y2 - y1
  const dr = Math.hypot(dx, dy)
  if (dr < 1) return `M ${x1} ${y1} L ${x2} ${y2}`
  // Two perpendicular unit vectors — pick the one that bows "up" so all
  // arcs lean the same way visually (improves readability when many
  // arcs cross the same hemisphere).
  let px = -dy / dr, py = dx / dr
  if (py > 0) { px = -px; py = -py }
  const mx = (x1 + x2) / 2 + px * dr * archFactor
  const my = (y1 + y2) / 2 + py * dr * archFactor
  return `M ${x1} ${y1} Q ${mx} ${my} ${x2} ${y2}`
}

// Stable [0, 1) hash from a string. Two callers with the same string
// get identical numbers, so the same IP always lands at the same
// jittered spot — re-renders don't shuffle the arcs around.
function hash01(s) {
  let h = 2166136261
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  // To [0, 1):
  return ((h >>> 0) % 100000) / 100000
}

export default function WorldMapView({
  countries = [],
  arcs = [],
  homeLat, homeLon, homeLabel = 'Home',
  alertsOnly = false,
  height = 480,
  onArcClick,
  onArcContextMenu,
  onCountryClick,
  // When set, only the arc + dot for this IP render at full opacity;
  // every other arc/dot drops to ~15% so the target reads clearly.
  // Driven by the IP context menu's "Highlight on World map" action.
  highlightedIp = null,
  // Fires when the user clicks on the map background (a country, the
  // ocean) so the parent can clear the highlight state.
  onMapBackgroundClick,
  // Fires when the user clicks a cluster dot (multiple IPs at the
  // same coord). Payload is { arcs: [...], mouse: {x,y} } so the
  // parent can render a popover at the cursor position.
  onClusterOpen,
  // Fires when the per-arc hover-time IPinfo lookup returns precise
  // data. Lets the parent splice those coords into its precision
  // cache + re-merge into arcs so the visible arc snaps to the
  // accurate location, not just the tooltip.
  onPrecisionLookup,
}) {
  // View state — controlled so + / - / reset can drive it alongside
  // drag-pan and wheel-zoom.
  const [position, setPosition] = useState({ coordinates: [0, 20], zoom: 1 })
  const containerRef = useRef(null)

  // Tooltip state. Two kinds: hovering a country, or hovering an arc.
  // We keep them in one piece of state so only one shows at a time.
  // `mouse` is in container-relative pixel space so we can absolutely
  // position the tooltip overlay div.
  const [hover, setHover] = useState(null) // { kind: 'country'|'arc', data, mouse: {x,y} }

  // IPinfo enrichment cache. Keyed by IP. When the user hovers an arc
  // for ≥350ms we fetch precise city/coords via /api/geo/lookup and
  // splice them into the tooltip without re-fetching on subsequent
  // hovers. Stays local to this component lifetime.
  const [enrichment, setEnrichment] = useState({}) // { [ip]: {city, region, ...} }
  const enrichTimerRef = useRef(null)
  useEffect(() => {
    if (!hover || hover.kind !== 'arc' || !hover.data?.dst_ip) {
      if (enrichTimerRef.current) clearTimeout(enrichTimerRef.current)
      return
    }
    const ip = hover.data.dst_ip
    if (enrichment[ip]) return  // already fetched
    if (enrichTimerRef.current) clearTimeout(enrichTimerRef.current)
    enrichTimerRef.current = setTimeout(async () => {
      try {
        const r = await api.geo.lookup(ip)
        if (r && (r.city || r.region || r.hostname)) {
          setEnrichment((prev) => ({ ...prev, [ip]: r }))
          // Hand the precise coords back up so the arc itself can be
          // repositioned in real time — not just the tooltip.
          if (onPrecisionLookup && r.latitude != null && r.longitude != null) {
            onPrecisionLookup(ip, {
              latitude:  r.latitude,
              longitude: r.longitude,
              country:   r.country_code,
              city:      r.city,
              region:    r.region,
              asn:       r.asn,
              as_name:   r.as_name,
            })
          }
        }
      } catch {}
    }, 350)
    return () => { if (enrichTimerRef.current) clearTimeout(enrichTimerRef.current) }
  }, [hover, enrichment, onPrecisionLookup])

  const zoomIn   = useCallback(() => setPosition((p) => ({ ...p, zoom: Math.min(ZOOM_MAX, p.zoom * ZOOM_STEP) })), [])
  const zoomOut  = useCallback(() => setPosition((p) => ({ ...p, zoom: Math.max(ZOOM_MIN, p.zoom / ZOOM_STEP) })), [])
  const resetView = useCallback(() => setPosition({ coordinates: [0, 20], zoom: 1 }), [])

  // Country -> count lookup + colour scale, recomputed only when data
  // or the alerts-only toggle changes.
  //
  // Scale: log-mapped, not linear. On a US-heavy network (max=500+) a
  // country with 1-2 flows would sit at fraction 0.002 of a linear
  // orange ramp — visually identical to the unfilled card colour, so
  // Brazil with a single flow appeared "not highlighted." Wrapping
  // the input through log1p compresses the high end and gives small
  // counts a clearly visible tint. The legend strip below renders
  // count 1 vs count max so the user can read the mapping.
  const { counts, scale, maxCount, byCode } = useMemo(() => {
    const c = {}
    const map = {}
    let max = 0
    for (const row of countries) {
      const key = row.country
      const value = alertsOnly ? row.alert_count : row.count
      c[key] = value
      map[key] = row
      if (value > max) max = value
    }
    const logMax = Math.log1p(Math.max(1, max))
    const baseScale = scaleSequential(interpolateOranges).domain([0, logMax])
    // Floor at ~0.18 of the gradient so even count=1 reads as orange,
    // not near-white. Floors at the lighter end of the colourway —
    // pale orange — so the visual hierarchy (more = darker) is
    // preserved.
    const FLOOR = 0.18
    const scale = (v) => {
      if (v <= 0) return baseScale(0)
      const t = Math.log1p(v) / logMax        // 0..1
      const lifted = FLOOR + (1 - FLOOR) * t   // FLOOR..1
      return baseScale(lifted * logMax)
    }
    return { counts: c, scale, maxCount: max, byCode: map }
  }, [countries, alertsOnly])

  // Pre-project arc endpoints. The home anchor is constant across all
  // arcs, so project it once. Each arc gets a SVG path string.
  const arcPaths = useMemo(() => {
    if (homeLat == null || homeLon == null) return []
    const [hx, hy] = PROJECTION([homeLon, homeLat]) || [null, null]
    if (hx == null) return []
    // Two-step build:
    //   1. Project every arc honestly (no lat/lon jitter — endpoints
    //      have to land at the real location, especially for small
    //      countries where ±0.5° would push them outside their
    //      borders). Vary the arc-curve height by a hash of dst_ip
    //      so arcs sharing an endpoint fan out across a wide vertical
    //      range and read as distinct paths.
    //   2. Group by rounded coordinate to find clusters (multiple
    //      IPs at the same point — Kansas centroid is the worst
    //      offender). The first arc in each cluster carries a
    //      _clusterSize and _clusterIps[]; subsequent arcs at the
    //      same point flag _hideDot so we only draw one dot per
    //      cluster (with a +N badge on it).
    const built = arcs
      .map((a) => {
        if (a.latitude == null || a.longitude == null) return null
        const [x, y] = PROJECTION([a.longitude, a.latitude]) || [null, null]
        if (x == null) return null
        const h = hash01(String(a.dst_ip || a.country || ''))
        // 0.10–0.55: wide spread so overlapping endpoints still
        // produce visibly distinct curves. Same IP always picks the
        // same archFactor (hash-driven) so re-renders are stable.
        const arch = 0.10 + h * 0.45
        return {
          ...a,
          _hx: hx, _hy: hy, _x: x, _y: y,
          _d: arcPath(hx, hy, x, y, arch),
        }
      })
      .filter(Boolean)

    // Cluster pass. Round to 2 decimals (~1km) so genuinely identical
    // points group while distinct nearby cities don't get merged.
    const clusters = new Map()  // key -> { count, ips[] }
    for (const b of built) {
      const key = `${Math.round(b.latitude * 100)},${Math.round(b.longitude * 100)}`
      let c = clusters.get(key)
      if (!c) {
        c = { count: 0, ips: [], firstArc: b }
        clusters.set(key, c)
      }
      c.count += 1
      c.ips.push(b)
    }
    // Tag each arc with cluster metadata.
    for (const b of built) {
      const key = `${Math.round(b.latitude * 100)},${Math.round(b.longitude * 100)}`
      const c = clusters.get(key)
      const isAnchor = c.firstArc === b
      b._clusterKey = key
      b._clusterSize = c.count
      b._hideDot = c.count > 1 && !isAnchor
      if (isAnchor && c.count > 1) {
        // Top-by-count list for the popover; cap at 50 to keep it
        // manageable when a cluster has hundreds of IPs.
        b._clusterArcs = [...c.ips].sort(
          (p, q) => (q.count || 0) - (p.count || 0),
        ).slice(0, 50)
      }
    }
    return built
  }, [arcs, homeLat, homeLon])

  // Counter-scale visual elements so they stay proportional as the user
  // zooms in (otherwise borders get chunky, dots bloat into balloons).
  const inv = 1 / position.zoom

  // Track mouse position relative to the container for tooltip placement
  const handleMouseMove = useCallback((e) => {
    if (!containerRef.current || !hover) return
    const rect = containerRef.current.getBoundingClientRect()
    setHover((h) => h ? { ...h, mouse: { x: e.clientX - rect.left, y: e.clientY - rect.top } } : h)
  }, [hover])

  return (
    <div
      ref={containerRef}
      onMouseMove={handleMouseMove}
      onMouseLeave={() => setHover(null)}
      onClick={(e) => {
        // Click on map background (not a country path or arc handler)
        // clears any active highlight. Country and arc handlers stop
        // propagation, so this only fires for "blank" clicks.
        if (highlightedIp) onMapBackgroundClick?.()
      }}
      style={{
        position: 'relative',
        width: '100%',
        height,
        background: 'var(--color-card-2)',
        borderRadius: 12,
        overflow: 'hidden',
        border: '1px solid var(--color-border)',
      }}
    >
      <ComposableMap
        projection="geoEqualEarth"
        width={MAP_W}
        height={MAP_H}
        style={{ width: '100%', height: '100%' }}
        projectionConfig={{ scale: 175 }}
      >
        <ZoomableGroup
          zoom={position.zoom}
          center={position.coordinates}
          minZoom={ZOOM_MIN}
          maxZoom={ZOOM_MAX}
          onMoveEnd={(p) => setPosition(p)}
        >
          {/* Subtle ocean fill behind the map (caught by the geographies' negative-space) */}
          <Geographies geography={WORLD_ATLAS}>
            {({ geographies }) =>
              geographies.map((geo) => {
                const a2 = geoToAlpha2(geo)
                const count = a2 ? counts[a2] || 0 : 0
                const row = a2 ? byCode[a2] : null
                const fill = count > 0 ? scale(count) : 'var(--color-card)'
                return (
                  <Geography
                    key={geo.rsmKey}
                    geography={geo}
                    fill={fill}
                    stroke="var(--color-border)"
                    strokeWidth={0.5 * inv}
                    onMouseEnter={(e) => {
                      setHover({
                        kind: 'country',
                        data: { a2, name: geo.properties?.name, row },
                        mouse: containerRef.current
                          ? {
                              x: e.clientX - containerRef.current.getBoundingClientRect().left,
                              y: e.clientY - containerRef.current.getBoundingClientRect().top,
                            }
                          : { x: 0, y: 0 },
                      })
                    }}
                    onMouseLeave={() => setHover(null)}
                    onClick={() => {
                      if (a2 && row && onCountryClick) onCountryClick(row)
                    }}
                    style={{
                      // Don't change the fill on hover — the fill is
                      // the heatmap value, so brightening it falsely
                      // suggests "this country just got hot." Instead
                      // we thicken the outline in the accent colour;
                      // the country-name tooltip already conveys
                      // which one is being hovered.
                      default: { outline: 'none', cursor: count > 0 ? 'pointer' : 'default' },
                      hover:   { outline: 'none',
                                 fill: fill,
                                 stroke: 'var(--color-accent)',
                                 strokeWidth: 1.2 * inv },
                      pressed: { outline: 'none' },
                    }}
                  />
                )
              })
            }
          </Geographies>

          {/* Curved arcs (Bezier paths). When the user hovers one arc,
              the others fade so the highlighted route reads clearly.
              Each arc is rendered as a wide transparent hit-target +
              a thin visible stroke. */}
          {(() => {
            const hoveredIp = hover?.kind === 'arc' ? hover.data?.dst_ip : null
            // Highlight wins over hover. When `highlightedIp` is set
            // (context-menu "Highlight on World map") we focus that
            // specific arc regardless of where the cursor is.
            const focusIp = highlightedIp || hoveredIp
            // For country-aggregated arcs, stroke width encodes volume
            // so heavy-traffic countries stand out at a glance.
            // log scale keeps the dynamic range usable (top hitter ~50k
            // flows; long tail ~10).
            const maxCount = Math.max(1, ...arcPaths.map((a) => a.count || 0))
            return arcPaths.map((a, i) => {
              const isAlert = !!a.last_is_alert
              const colour = isAlert ? 'var(--color-crit-ink, #b91c1c)' : 'var(--color-accent)'
              const isFocused = focusIp === a.dst_ip
              const isDimmed  = focusIp != null && !isFocused
              // Country-arc thickness: 0.6 at low volume up to 2.4 at
              // top hitter. Per-IP arcs keep their original sizing.
              let baseW = isAlert ? 1.3 : 0.9
              if (a.is_country_arc && a.count > 0) {
                const t = Math.log10(a.count) / Math.log10(maxCount || 10)
                baseW = 0.6 + Math.min(1.8, t * 1.8)
              }
              const w = (isFocused ? baseW * 1.6 : baseW) * inv
              const opacity = isFocused ? 0.95 : isDimmed ? 0.12 : 0.6
              return (
                <g key={`arc-${a.dst_ip}-${i}`}>
                  <path
                    d={a._d}
                    fill="none"
                    stroke="transparent"
                    strokeWidth={9 * inv}
                    style={{ cursor: 'pointer' }}
                    onMouseEnter={(e) => {
                      setHover({
                        kind: 'arc',
                        data: a,
                        mouse: containerRef.current
                          ? {
                              x: e.clientX - containerRef.current.getBoundingClientRect().left,
                              y: e.clientY - containerRef.current.getBoundingClientRect().top,
                            }
                          : { x: 0, y: 0 },
                      })
                    }}
                    onMouseLeave={() => setHover(null)}
                    onClick={() => onArcClick?.(a)}
                    onContextMenu={(e) => onArcContextMenu?.(e, a)}
                  />
                  <path
                    d={a._d}
                    fill="none"
                    stroke={colour}
                    strokeWidth={w}
                    strokeOpacity={opacity}
                    strokeLinecap="round"
                    style={{
                      pointerEvents: 'none',
                      transition: 'stroke-opacity 140ms ease, stroke-width 140ms ease',
                    }}
                  />
                </g>
              )
            })
          })()}

          {/* Endpoint dots — only one dot per cluster (subsequent
              arcs at the exact same coord have _hideDot true). The
              +N cluster badge moves to its own layer below so it
              always paints (and receives clicks) on top of every
              arc hit-target. */}
          {(() => {
            const hoveredIp = hover?.kind === 'arc' ? hover.data?.dst_ip : null
            const focusIp = highlightedIp || hoveredIp
            return arcPaths.map((a, i) => {
              if (a._hideDot) return null
              const isAlert = !!a.last_is_alert
              const isFocused = focusIp === a.dst_ip
              const isDimmed  = focusIp != null && !isFocused
              const cluster = a._clusterSize > 1
              const r = (isAlert ? 3.2 : 2.2) * (cluster ? 1.4 : 1) * (isFocused ? 1.5 : 1) * inv
              const opacity = isFocused ? 1 : isDimmed ? 0.18 : 1
              return (
                <Marker
                  key={`m-${a.dst_ip}-${i}`}
                  coordinates={[a.longitude, a.latitude]}
                >
                  <circle
                    r={r}
                    fill={isAlert ? 'var(--color-crit-ink, #b91c1c)' : 'var(--color-accent)'}
                    stroke="var(--color-card)"
                    strokeWidth={0.7 * inv}
                    opacity={opacity}
                    style={{
                      pointerEvents: 'none',
                      transition: 'opacity 140ms ease, r 140ms ease',
                    }}
                  />
                </Marker>
              )
            })
          })()}

          {/* +N cluster badges, top layer. Rendered AFTER all arcs
              and dots so SVG event hit-testing routes clicks here
              first — no more arc hit-targets stealing clicks aimed
              at the badge. Dark pill style (text-on-card) so it
              reads as a UI element instead of mixing with the heat
              fill. */}
          {(() => {
            const hoveredIp = hover?.kind === 'arc' ? hover.data?.dst_ip : null
            const focusIp = highlightedIp || hoveredIp
            return arcPaths.map((a, i) => {
              if (a._hideDot || (a._clusterSize || 0) <= 1) return null
              const isFocused = focusIp === a.dst_ip
              const isDimmed  = focusIp != null && !isFocused
              const opacity = isFocused ? 1 : isDimmed ? 0.35 : 1
              const isAlert = !!a.last_is_alert
              const label = a._clusterSize > 99 ? '99+' : String(a._clusterSize)
              const dotR  = (isAlert ? 3.2 : 2.2) * 1.4 * inv
              const pillW = (label.length === 1 ? 13 : label.length === 2 ? 17 : 21) * inv
              const pillH = 13 * inv
              const cx = dotR + pillW / 2 - 2 * inv
              const cy = -dotR - pillH / 2 + 2 * inv
              return (
                <Marker
                  key={`badge-${a.dst_ip}-${i}`}
                  coordinates={[a.longitude, a.latitude]}
                >
                  <g
                    onClick={(e) => {
                      e.stopPropagation()
                      if (containerRef.current && onClusterOpen) {
                        const rect = containerRef.current.getBoundingClientRect()
                        onClusterOpen({
                          arcs: a._clusterArcs || [],
                          mouse: {
                            x: e.clientX - rect.left,
                            y: e.clientY - rect.top,
                          },
                        })
                      }
                    }}
                    style={{ cursor: 'pointer' }}
                  >
                    {/* Invisible hit-target a few px larger than the
                        visible pill so clicking "near" the badge
                        still opens it. */}
                    <rect
                      x={cx - pillW / 2 - 3 * inv}
                      y={cy - pillH / 2 - 3 * inv}
                      width={pillW + 6 * inv}
                      height={pillH + 6 * inv}
                      rx={(pillH + 6 * inv) / 2}
                      fill="transparent"
                    />
                    <rect
                      x={cx - pillW / 2}
                      y={cy - pillH / 2}
                      width={pillW}
                      height={pillH}
                      rx={pillH / 2}
                      ry={pillH / 2}
                      // Dark pill that doesn't blend with the heat
                      // shading. Accent border tints subtly to the
                      // cluster's alert status without losing the
                      // pop against orange continents.
                      fill="rgba(15, 17, 21, 0.92)"
                      stroke={isAlert ? 'var(--color-crit-ink, #b91c1c)' : 'var(--color-accent)'}
                      strokeWidth={1 * inv}
                      opacity={opacity}
                    />
                    <text
                      x={cx}
                      y={cy}
                      textAnchor="middle"
                      dominantBaseline="central"
                      opacity={opacity}
                      style={{
                        fontSize: 9 * inv,
                        fontWeight: 700,
                        fill: 'white',
                        fontFamily: 'inherit',
                        fontVariantNumeric: 'tabular-nums',
                        pointerEvents: 'none',
                      }}
                    >
                      {label}
                    </text>
                  </g>
                </Marker>
              )
            })
          })()}

          {/* Home pin — rendered last so it sits on top of arcs */}
          {homeLat != null && homeLon != null && (
            <Marker coordinates={[homeLon, homeLat]}>
              <g style={{ pointerEvents: 'none' }}>
                {/* Pulse */}
                <circle r={9 * inv} fill="var(--color-accent)" fillOpacity={0.18} />
                <circle r={4 * inv} fill="var(--color-accent)"
                        stroke="var(--color-card)" strokeWidth={1 * inv} />
                {/* Label backdrop (dark pill) — sized to label length × char width */}
                <HomeLabel label={homeLabel} inv={inv} />
              </g>
            </Marker>
          )}
        </ZoomableGroup>
      </ComposableMap>

      {/* Zoom controls overlay */}
      <div
        style={{
          position: 'absolute', top: 12, right: 12,
          display: 'flex', flexDirection: 'column', gap: 4,
        }}
      >
        <MapButton onClick={zoomIn}    title="Zoom in"><Plus size={13} strokeWidth={2} /></MapButton>
        <MapButton onClick={zoomOut}   title="Zoom out"><Minus size={13} strokeWidth={2} /></MapButton>
        <MapButton onClick={resetView} title="Reset view"><Maximize2 size={12} strokeWidth={2} /></MapButton>
      </div>

      {/* Zoom indicator */}
      <div
        style={{
          position: 'absolute', top: 14, left: 14,
          fontSize: 10.5, fontFamily: 'inherit',
          color: 'var(--color-text-faint)',
          background: 'var(--color-card)',
          border: '1px solid var(--color-border)',
          padding: '2px 7px',
          borderRadius: 999,
        }}
      >
        {position.zoom.toFixed(1)}×
      </div>

      {/* Legend strip */}
      <div
        style={{
          position: 'absolute',
          bottom: 12, left: 14,
          display: 'flex', alignItems: 'center', gap: 8,
          fontSize: 11,
          color: 'var(--color-text-muted)',
          background: 'var(--color-card)',
          border: '1px solid var(--color-border)',
          padding: '4px 10px',
          borderRadius: 999,
        }}
      >
        <span>0</span>
        <div
          style={{
            width: 110, height: 8, borderRadius: 999,
            background: `linear-gradient(to right, ${scale(0)}, ${scale(Math.max(1, maxCount))})`,
          }}
        />
        <span>{maxCount}</span>
        <span style={{ marginLeft: 6, color: 'var(--color-text-faint)' }}>
          {alertsOnly ? 'alerts / country' : 'flows / country'}
        </span>
      </div>

      {/* Tooltip overlay (country or arc) */}
      {hover && <HoverTooltip hover={hover} alertsOnly={alertsOnly} enrichment={enrichment} />}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function HomeLabel({ label, inv }) {
  // Approx text width: 6px per char at fontSize=10. Multiply by inv so
  // the backdrop pill keeps the same on-screen size at any zoom level.
  const fontSize = 10 * inv
  const padding = 4 * inv
  const charW = 5.8 * inv
  const w = Math.max(20 * inv, label.length * charW + padding * 2)
  const h = fontSize + padding * 1.5
  const y = -10 * inv  // above the pin
  return (
    <g>
      <rect
        x={-w / 2}
        y={y - h + padding * 0.5}
        width={w}
        height={h}
        rx={h / 2}
        ry={h / 2}
        fill="rgba(0, 0, 0, 0.65)"
      />
      <text
        y={y - padding * 0.5}
        textAnchor="middle"
        style={{
          fontSize,
          fill: 'white',
          fontFamily: 'inherit',
          fontWeight: 600,
          pointerEvents: 'none',
        }}
      >
        {label}
      </text>
    </g>
  )
}

function HoverTooltip({ hover, alertsOnly, enrichment = {} }) {
  const { kind, data, mouse } = hover
  // Position the tooltip slightly offset from the cursor so it doesn't
  // cover the thing being hovered. Flip to the left side when near
  // the right edge of the container.
  const offsetX = 14
  const offsetY = 14
  const x = mouse.x + offsetX
  const y = mouse.y + offsetY
  return (
    <div
      style={{
        position: 'absolute',
        left: x, top: y,
        pointerEvents: 'none',
        background: 'rgba(0,0,0,0.85)',
        color: 'white',
        border: '1px solid rgba(255,255,255,0.1)',
        padding: '8px 12px',
        borderRadius: 8,
        fontSize: 11.5,
        lineHeight: 1.45,
        minWidth: 180,
        maxWidth: 260,
        boxShadow: '0 4px 16px rgba(0,0,0,0.35)',
        zIndex: 50,
      }}
    >
      {kind === 'country' && <CountryTooltipBody data={data} alertsOnly={alertsOnly} />}
      {kind === 'arc'     && <ArcTooltipBody     data={data} enriched={enrichment[data.dst_ip]} />}
    </div>
  )
}

function CountryTooltipBody({ data, alertsOnly }) {
  const { a2, name, row } = data
  return (
    <>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 6, marginBottom: 4 }}>
        <span style={{ fontWeight: 700, fontSize: 12.5 }}>{name || a2 || 'Unknown'}</span>
        {a2 && <span style={{ fontFamily: 'monospace', fontSize: 10, opacity: 0.6 }}>{a2}</span>}
      </div>
      {row ? (
        <div style={{ display: 'grid', gridTemplateColumns: 'auto 1fr', columnGap: 10, rowGap: 2, fontSize: 11 }}>
          <span style={{ opacity: 0.65 }}>flows</span>
          <span style={{ fontFamily: 'monospace', fontWeight: 600, textAlign: 'right' }}>{fmtCount(row.count)}</span>
          <span style={{ opacity: 0.65 }}>alerts</span>
          <span style={{
            fontFamily: 'monospace', fontWeight: 600, textAlign: 'right',
            color: row.alert_count > 0 ? '#fca5a5' : 'inherit',
          }}>{fmtCount(row.alert_count)}</span>
          {row.anomaly_count > 0 && (
            <>
              <span style={{ opacity: 0.65 }}>anomalies</span>
              <span style={{ fontFamily: 'monospace', fontWeight: 600, textAlign: 'right' }}>{fmtCount(row.anomaly_count)}</span>
            </>
          )}
          {/* Per-direction byte counts reframed from the operator's
              perspective: "received from <country>" = inbound bytes
              (remote → home), "sent to <country>" = outbound bytes
              (home → remote). Reads more naturally than the raw
              direction labels. */}
          {(row.inbound_bytes > 0 || row.outbound_bytes > 0) && (
            <>
              <span style={{ opacity: 0.65 }}>received from</span>
              <span style={{ fontFamily: 'monospace', fontWeight: 600, textAlign: 'right' }}>
                ↓ {fmtBytes(row.inbound_bytes || 0)}
              </span>
              <span style={{ opacity: 0.65 }}>sent to</span>
              <span style={{ fontFamily: 'monospace', fontWeight: 600, textAlign: 'right' }}>
                ↑ {fmtBytes(row.outbound_bytes || 0)}
              </span>
            </>
          )}
        </div>
      ) : (
        <div style={{ opacity: 0.5, fontSize: 11 }}>
          {alertsOnly ? 'No alerts here' : 'No traffic in window'}
        </div>
      )}
      {row && <div style={{ marginTop: 6, fontSize: 10, opacity: 0.55 }}>click to filter</div>}
    </>
  )
}

function ArcTooltipBody({ data, enriched }) {
  // Country-aggregated arcs render with a different shape than the
  // (now sidebar-only) per-IP arcs. Country arcs have no AS / city
  // / hostname, just country-level counts.
  if (data.is_country_arc) {
    return <CountryArcTooltipBody data={data} />
  }
  // Per-IP path (kept for forward-compat; map currently uses country
  // arcs but the sidebar still routes through the same hover system).
  const city    = enriched?.city    || data.city
  const region  = enriched?.region
  const country = enriched?.country_name || data.country_name || data.country
  const asName  = enriched?.as_name || data.as_name
  const asn     = enriched?.asn     || data.asn
  const host    = enriched?.hostname
  const tz      = enriched?.timezone
  const isPrecise = !!(enriched && (enriched.city || enriched.region))

  // Compose the location line: "Mountain View, California, US" if all
  // three are present; degrade gracefully otherwise.
  const locParts = [city, region, country].filter(Boolean)
  return (
    <>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 6, marginBottom: 4 }}>
        <span style={{ fontFamily: 'monospace', fontWeight: 700, fontSize: 12.5 }}>{data.dst_ip}</span>
        {data.last_is_alert && (
          <span style={{
            fontSize: 9.5, fontWeight: 700, color: '#fca5a5',
            padding: '1px 5px', borderRadius: 4,
            background: 'rgba(239, 68, 68, 0.18)',
          }}>
            ALERT
          </span>
        )}
        {isPrecise && (
          <span style={{
            fontSize: 9.5, fontWeight: 600, color: 'rgba(110, 231, 183, 0.9)',
            padding: '1px 5px', borderRadius: 4,
            background: 'rgba(16, 185, 129, 0.12)',
          }}>
            precise
          </span>
        )}
      </div>
      {host && (
        <div style={{ fontSize: 10.5, fontFamily: 'monospace', opacity: 0.55, marginBottom: 2 }}>
          {host}
        </div>
      )}
      <div style={{ fontSize: 11, opacity: 0.75, marginBottom: 6 }}>
        {locParts.length > 0 ? locParts.join(', ') : (data.country || 'Unknown')}
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'auto 1fr', columnGap: 10, rowGap: 2, fontSize: 11 }}>
        {(asName || asn) && (
          <>
            <span style={{ opacity: 0.65 }}>network</span>
            <span style={{ fontWeight: 600, textAlign: 'right' }}>
              {asName || asn}
              {asName && asn && (
                <span style={{ marginLeft: 4, fontFamily: 'monospace', fontSize: 9.5, opacity: 0.5 }}>{asn}</span>
              )}
            </span>
          </>
        )}
        <span style={{ opacity: 0.65 }}>flows</span>
        <span style={{ fontFamily: 'monospace', fontWeight: 600, textAlign: 'right' }}>{fmtCount(data.count)}</span>
        {data.alert_count > 0 && (
          <>
            <span style={{ opacity: 0.65 }}>alerts</span>
            <span style={{
              fontFamily: 'monospace', fontWeight: 600, textAlign: 'right', color: '#fca5a5',
            }}>{fmtCount(data.alert_count)}</span>
          </>
        )}
        {data.total_bytes != null && (
          <>
            <span style={{ opacity: 0.65 }}>bytes</span>
            <span style={{ fontFamily: 'monospace', fontWeight: 600, textAlign: 'right' }}>
              {fmtBytes(data.total_bytes)}
            </span>
          </>
        )}
        {data.last_category && (
          <>
            <span style={{ opacity: 0.65 }}>last verdict</span>
            <span style={{ fontWeight: 600, textAlign: 'right' }}>{data.last_category}</span>
          </>
        )}
        {tz && (
          <>
            <span style={{ opacity: 0.65 }}>tz</span>
            <span style={{ fontFamily: 'monospace', fontSize: 10.5, textAlign: 'right', opacity: 0.7 }}>{tz}</span>
          </>
        )}
      </div>
      <div style={{ marginTop: 6, fontSize: 10, opacity: 0.6 }}>click to inspect in Forensics</div>
    </>
  )
}

// Tooltip body for the country-aggregated arcs that the map draws.
// Keeps the same visual rhythm as the country-hover tooltip so the
// two read consistently.
function CountryArcTooltipBody({ data }) {
  const hasAlert = (data.alert_count || 0) > 0
  return (
    <>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 6, marginBottom: 4 }}>
        <span style={{ fontWeight: 700, fontSize: 12.5 }}>
          {data.country_name || data.country || 'Unknown'}
        </span>
        {data.country && (
          <span style={{ fontFamily: 'monospace', fontSize: 10, opacity: 0.6 }}>
            {data.country}
          </span>
        )}
        {hasAlert && (
          <span style={{
            fontSize: 9.5, fontWeight: 700, color: '#fca5a5',
            padding: '1px 5px', borderRadius: 4,
            background: 'rgba(239, 68, 68, 0.18)',
          }}>
            ALERT
          </span>
        )}
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'auto 1fr', columnGap: 10, rowGap: 2, fontSize: 11 }}>
        <span style={{ opacity: 0.65 }}>flows</span>
        <span style={{ fontFamily: 'monospace', fontWeight: 600, textAlign: 'right' }}>
          {fmtCount(data.count)}
        </span>
        {hasAlert && (
          <>
            <span style={{ opacity: 0.65 }}>alerts</span>
            <span style={{
              fontFamily: 'monospace', fontWeight: 600, textAlign: 'right', color: '#fca5a5',
            }}>{fmtCount(data.alert_count)}</span>
          </>
        )}
        {(data.inbound_bytes > 0 || data.outbound_bytes > 0) && (
          <>
            <span style={{ opacity: 0.65 }}>received from</span>
            <span style={{ fontFamily: 'monospace', fontWeight: 600, textAlign: 'right' }}>
              ↓ {fmtBytes(data.inbound_bytes || 0)}
            </span>
            <span style={{ opacity: 0.65 }}>sent to</span>
            <span style={{ fontFamily: 'monospace', fontWeight: 600, textAlign: 'right' }}>
              ↑ {fmtBytes(data.outbound_bytes || 0)}
            </span>
          </>
        )}
      </div>
      <div style={{ marginTop: 6, fontSize: 10, opacity: 0.6 }}>click to filter sidebar to this country</div>
    </>
  )
}

function MapButton({ onClick, title, children }) {
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      style={{
        width: 28, height: 28,
        display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
        background: 'var(--color-card)',
        color: 'var(--color-text)',
        border: '1px solid var(--color-border)',
        borderRadius: 6,
        cursor: 'pointer',
        boxShadow: 'var(--sh-xs)',
        padding: 0,
      }}
      onMouseEnter={(e) => e.currentTarget.style.background = 'var(--color-hover)'}
      onMouseLeave={(e) => e.currentTarget.style.background = 'var(--color-card)'}
    >
      {children}
    </button>
  )
}

function fmtCount(n) {
  if (n == null) return '—'
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + 'M'
  if (n >= 1_000) return (n / 1_000).toFixed(n >= 10_000 ? 0 : 1) + 'k'
  return String(n)
}

function fmtBytes(n) {
  if (n == null) return '—'
  if (n >= 1024 * 1024 * 1024) return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB'
  if (n >= 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB'
  if (n >= 1024) return (n / 1024).toFixed(0) + ' KB'
  return n + ' B'
}
