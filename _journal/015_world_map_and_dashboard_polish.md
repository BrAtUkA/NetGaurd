# 015 — World map, geo enrichment, and dashboard polish

**Date:** 2026-05-17 / 4:00 PM
**Phase:** UX hardening. Detection is settled; the focus this week was making the operator surface read like a product instead of a research dashboard.
**Status:** Shipping. World map is fully interactive (fair-algorithm arcs, IPinfo precision, drill-down, byte scrubber, search, cluster popover). Forensics modal corrected. Aggregation surface widened by five endpoints.

---

## Why this entry exists

Journal 014 closed with "the IDS is a layered detector, the
characterization numbers are real, the demo path is documented." What
014 did *not* solve was the dashboard experience. The world-map view
was a coloured-country choropleth with straight chord lines, no
drill-down, no per-IP visibility, and the geographic data it rendered
was the inline MaxMind country guess (often a country centroid stacked
on every other IP from the same country). It read like a placeholder.

The work since journal 014 was a rebuild of that surface — and along
the way a non-trivial backend extension to support it (geo precision,
fair top-N, drill-down, byte-max, server-side search) — plus a
correctness fix in the forensics modal that had been quietly mislabeling
local vs. remote endpoints.

Short answer: **the map view is now a real piece of analytic UI**, the
backend serves five new aggregation shapes to drive it, and a
non-obvious frame-of-reference bug in the forensics modal that had been
present since the v2 redesign is fixed.

---

## The world-map rebuild (timeline)

The map went through enough rounds that it's worth a chronological
account. Each step was driven by an actual observed problem, not a
design wish-list.

### 1. Inline MaxMind only → progressive IPinfo precision

The first version of the map rendered every remote IP at its MaxMind
country-centroid coordinate. The visual result was 171 of 188 arcs all
landing at the same Kansas point because MaxMind couldn't pin them more
precisely than "United States." 171 arcs stacked pixel-perfect on the
same dot is indistinguishable from one arc.

**Fix:** two-tier enrichment.

- **Tier 1 (inline, free):** MaxMind GeoLite2-City + IPinfo Lite ASN
  mmdbs ship with the project. The flow processor stamps every flow
  with country, coords, ASN, and AS name at ingest time. Synchronous,
  ~50µs per lookup.
- **Tier 2 (on-demand, IPinfo API):** when the operator hovers an arc
  for ≥350ms or when a batch lookup is fired, we hit IPinfo's REST API
  for precise city / coords. Cached in a new `ipinfo_cache` MongoDB
  collection so the API budget only pays for the *first* sighting of
  any IP. Subsequent ticks read from Mongo.

Two new API routes back this:
- `POST /api/geo/precision-batch` — accepts a list of IPs, returns merged
  GeoLite2 + IPinfo data for each. Server-side parallel via a
  `ThreadPoolExecutor(max_workers=8)` so a 250-IP batch returns in ~1s
  instead of ~30s sequential.
- `GET /api/geo/lookup/{ip}` — single-shot variant for the
  hover-time precision pop.

On the frontend, a per-page `precisionCacheRef` ref accumulates results
across polling ticks; rows from the backend get re-merged through
`mergePrecision()` before render. The map's first paint uses MaxMind
coords (instant), then the precise coords overlay them within ~1s —
arcs visibly relocate to their real city positions as the batch
returns.

### 2. The "stacked-arc cluster" problem

Even with IPinfo precision, multiple IPs from the same CDN (Cloudflare
edge, Google front-end) really *do* live at the same lat/lon. The arc
endpoints stacked, dots stacked, and clicking the dot felt arbitrary —
which of the 14 IPs at this point did I just open?

**Fix:** explicit cluster detection in `WorldMapView.jsx`. Endpoints
are rounded to 2 decimals (~1km grid). When a coord has >1 IP, only
the first arc renders its endpoint dot; the others set `_hideDot=true`.
The anchor dot gets a `+N` badge.

The badge opens a `ClusterPopover` listing every IP at that point with
its AS name, alert state, and flow count. Click a row → open the IP
info modal for that endpoint.

The popover went through three layout iterations:

- v1: 260px wide, just a list of IPs. Couldn't tell *where* the
  cluster was geographically.
- v2: same, but the popover flashed in the wrong position on first
  paint. Fixed with `useLayoutEffect` — positioning runs
  synchronously after ref-attach but before browser paint, and the
  popover is `visibility: hidden` until positioned.
- v3 (today): 300px wide, header with flag emoji + country name +
  city, summary line ("12 endpoints · 4.2k flows · 3 alerting"), per-row
  alert chip when `last_is_alert`, AS-name primary in the secondary
  line.

### 3. Curve variation — "all my arcs are the same shape"

Quadratic Bezier `archFactor=0.28` for everything meant overlapping arcs
were one thick line, not several distinguishable curves.

**Fix:** `archFactor = 0.10 + hash01(dst_ip) * 0.45`. Deterministic
per-IP, stable across re-renders (so arcs don't shuffle on every
poll), spread across `[0.10, 0.55]` so heavily-overlapping endpoints
fan out vertically into visibly different curves.

Earlier rounds tried lat/lon jitter to scatter endpoints — rejected
because jitter pushed arcs outside their country borders for small
countries. The pure-archFactor variation keeps endpoints honest while
still rendering legible bundles.

### 4. The "shaded country with no arc" problem

The smart top-N algorithm was returning the top 250 *most-active*
remote endpoints globally. On a US-heavy network that meant ~48 of 119
countries with traffic had zero arcs because their endpoints didn't
crack the top 250. The country was shaded orange but no line went to
it — visually broken.

**Fix:** fairness pass in MongoDB via `$facet`. Two branches:
- `top_per_country` — guarantees one arc to *every* country with traffic
  (`$group` by country, `$top` per group).
- `top_by_count` — fills the rest of the budget with the most active
  endpoints overall.

Union, dedup by `remote_ip`, sort, return. Every shaded country now has
at least one arc.

A side benefit: the older pipeline pre-sorted *all* matched flows by
timestamp globally so `$first` would pick the most recent one for
`last_seen` / `last_category`. On a 24h window that meant sorting 120k+
docs in memory before grouping — multi-second latency. The new shape
uses per-group accumulators (`$max` for last_seen, `$top` for last
category — Mongo 5.2+). Drops 24h-window arc latency from ~2.4s to
~250ms.

### 5. Country drill-down

The 250-arc pool is good for the global view but useless if the
operator wants to inspect a specific country. Clicking the country
filter would narrow the *displayed* arcs to whichever ones happened to
be in the global pool — frequently just 1 or 2.

**New endpoint:** `GET /api/agg/geo-arcs/by-country/{country}`. Lifts
the fairness pass (no longer needed — we already chose the country),
returns up to 250 arcs *inside that country*. The frontend swaps to
this when a country is selected.

### 6. Hong Kong arcs disappearing

The Natural Earth 110m world atlas the map renders doesn't draw
boundaries for Hong Kong, Macau, or several other SAR/territory
codes — HK flows visually land inside the CN polygon on the map but
carry their own ISO codes in MaxMind. Clicking "China" filtered
`dst_country == "CN"` exactly, so HK arcs *disappeared* even though
they had been visually inside the polygon a moment earlier.

**Fix:** a backend `COUNTRY_GROUPS = {"CN": ["CN", "HK", "MO"]}` map
applied in `_geo_arcs_fair` and `max_bytes_per_ip`. Clicking China now
drills into CN + HK + MO. The sidebar still lists HK on its own so an
operator who specifically wants HK can filter to just that.

### 7. Arc endpoints "moving" when you click a country

Observed late: after clicking a country, dots would *snap* to slightly
different positions over the next few seconds. Diagnosed: the
drill-down arcs were fetched fresh and inserted into state without
running through `mergePrecision`. The global pool had already
accumulated IPinfo coords in `precisionCacheRef`, but the drill-down
arcs ignored that cache and rendered at raw MaxMind coords. Then when
the next polling tick's precision-batch returned, the arcs jumped.

**Fix:** the drill-down effect now runs the fetched rows through
`mergePrecision()` immediately, fires its own `precisionBatch()` for any
unenriched IPs, and `onArcPrecisionLookup` updates *both* pools when
hover-time data arrives. No more snap.

### 8. Direction-aware filtering

The map had an "Alerts only" toggle but no way to ask "show me only
*inbound* traffic" or "only outbound." Useful for triage — a
brute-force attempt looks very different from a beacon to a C2.

**Added:** a `direction` query param (`all` / `inbound` / `outbound`)
threaded through `geo_arcs`, `geo_arcs_by_country`, `geo_distribution`,
and `max_bytes_per_ip`. Inbound = remote→home, outbound = home→remote,
keyed off the `remote_ip` field the flow processor already stamps.

The country tooltip and the country-aggregated arc tooltip both now
show received-from-vs-sent-to byte totals separately so the operator
can see direction-of-pressure at a glance.

### 9. Server-side search

The map's search box used to filter the loaded pool client-side.
Worked fine — until I noticed that an "amazon" search against a
Cloudflare-heavy network surfaced zero AWS endpoints because none of
them had cracked the top 250 by count.

**Fix:** `q` query param threaded into `_geo_arcs_fair`. Regex matches
across `remote_ip` / `dst_ip` / `dst_asn` / `dst_as_name` /
`dst_country` / `dst_country_name` / `dst_city`. Numeric-and-dots
queries treated as IP-prefix matches; everything else is
case-insensitive substring. Searching also disables the fairness pass
(if the operator asked for "amazon," they don't want one-per-country
balancing).

Debounced 250ms on the frontend so typing "cloudflare" issues one
request, not ten.

### 10. Byte-threshold scrubber

Adding a "minimum bytes" filter to hide quiet traffic — but a slider
whose max is "the heaviest IP in the loaded pool" understates the
range. A multi-GB flow could exist in the window without being in the
top-250-by-count pool.

**New endpoint:** `GET /api/agg/max-bytes-per-ip`. Returns the heaviest
single-IP byte total in the window with the same filters as the arcs
query. The scrubber's right end uses this so the slider scale tracks
the real dataset, not whatever happened to be loaded.

Log-mapped position (small thresholds aren't crammed against the left
edge), custom-built track + thumb (native `<input type=range>` styling
is unfixable cross-engine), and a fixed-height row so the Reset button
appearing/disappearing doesn't shift layout.

---

## New backend surface

Five new routes added to `backend/app/api/routes/aggregations.py`:

| Route | Purpose |
|---|---|
| `GET /agg/geo-distribution?direction=…` | Per-country choropheth data, now direction-aware. |
| `GET /agg/geo-arcs?direction=…&q=…` | Top-N global arcs with fairness pass + search. |
| `GET /agg/geo-arcs/by-country/{country}` | Drill-down arcs for one country (CN expands to CN+HK+MO). |
| `GET /agg/max-bytes-per-ip` | Heaviest single-IP byte total — drives scrubber upper bound. |
| `GET /agg/internal-traffic` | LAN-only flow/alert counter (map can't plot RFC1918). |

And two new geo endpoints in `backend/app/api/routes/geo.py`:

| Route | Purpose |
|---|---|
| `GET /geo/lookup/{ip}` | Single-IP IPinfo lookup, used by hover-time precision. |
| `POST /geo/precision-batch` | Parallel batch IPinfo lookups, returns merged data. |
| `GET /geo/details/{ip}` | Full IP detail bundle (geo + RDAP + reverse DNS + flow history). Powers the IP info modal. |

`details` is the heavy one: it composes geo, RDAP (registry / abuse
contact), reverse DNS, and a flow-history query into a single response
the `IpInfoModal` consumes. Saved the frontend from issuing 4 separate
requests every time the operator opens an IP.

---

## Forensics modal correctness (the quiet bug)

Late in the session I noticed something wrong with the `TimelineEntryModal`
in `frontend/src/pages/Forensics.jsx`. Looking at a real alert:

```
203.0.113.45 → 192.168.1.2
Direction: outbound (this IP initiated)
Local:  203.0.113.45    ← actually the public attacker
Remote: 192.168.1.2      ← actually our LAN host
```

The modal was deriving local/remote from `row.direction`, which is
*page-relative* — relative to the IP whose forensic page is open. On a
forensic page for `203.0.113.45`, that IP is the page's subject and
gets called "local," even though network-relatively it's the remote
public endpoint.

**Fix:** derive everything from `row.remote_ip` (the public endpoint
the FlowProcessor stamps at ingest time), not from the page-relative
direction. Splits the identity section into three blocks: "Local
endpoint (your network)," "Remote endpoint," and "Flow." The direction
badge now shows `↓ inbound` / `↑ outbound` / `↔ local` based on
whether the remote IP is src, dst, or absent. The footer "Investigate"
button targets the remote IP (the public one), which is the right thing
to investigate.

This had been present since the v2 forensics redesign in journal 013.
Found only because a screenshot caught it in the wild.

---

## Files added / changed

### New files

- `frontend/src/components/Map/WorldMapView.jsx` — react-simple-maps
  renderer with curved Bezier arcs, cluster detection, +N badges,
  hover tooltips, zoom controls.
- `frontend/src/components/Map/countryCentroids.js` — alpha-2 → centroid
  lookup. Used as fallback when neither MaxMind nor IPinfo returns
  coords (anycast addresses the precision APIs can't pin).
- `frontend/src/pages/WorldMap.jsx` — the page itself. Toolbar (alerts /
  direction / window / search / country chip), byte scrubber,
  WorldMapView, internal-traffic strip, sidebar with top countries +
  recent endpoints, cluster popover.
- `backend/app/api/routes/geo.py` — `lookup`, `precision-batch`,
  `details` routes.
- `backend/app/services/ipinfo_client.py` — REST client + Mongo cache
  + ThreadPoolExecutor batch path.

### Modified

- `backend/app/db/aggregations.py` — added `geo_distribution`,
  `geo_arcs`, `geo_arcs_by_country`, `max_bytes_per_ip`,
  `internal_traffic_summary`, plus the `COUNTRY_GROUPS` SAR-grouping
  helper. The `_geo_arcs_fair` `$facet` pipeline is the centerpiece —
  one `$group` pass yields both the by-count top-N and the
  by-country top-1, unioned and deduped.
- `backend/app/api/routes/aggregations.py` — five new routes.
- `backend/app/processing/flow_processor.py` — `_geo_for()` now stamps
  every flow with `remote_ip`, `dst_country`, `dst_city`, coords, ASN,
  AS name at insert time. Inlines what was previously a per-query
  enrichment.
- `frontend/src/pages/Forensics.jsx` — `TimelineEntryModal` now derives
  local/remote from `row.remote_ip`, not page-relative direction.
- `frontend/src/lib/api.js` — `geo` namespace (`lookup`, `details`,
  `precisionBatch`), `agg.geoArcs` / `geoArcsByCountry` /
  `geoDistribution` / `maxBytesPerIp` / `internalTraffic`.
- `frontend/src/lib/store.js` — `homeLat` / `homeLon` / `homeLabel`
  state for the map's home anchor.

---

## Numbers worth recording

| Metric | Value |
|---|---|
| `_geo_arcs_fair` latency, 24h window, ~120k flows | ~250ms (down from ~2.4s before the $facet rewrite) |
| `precision-batch` for 250 IPs, cold cache | ~1.0s (8-worker pool against IPinfo REST) |
| `precision-batch` for 250 IPs, warm Mongo cache | ~15ms |
| `geo/details` for one IP (geo + RDAP + rDNS + flows) | ~120-180ms |
| Initial map paint after page load (MaxMind only) | ~80ms after API response |
| Time to "precise coords" visible on map | ~1s in the steady state, ~3s on a brand-new IP cohort |
| Frontend bundle delta from this work | +47KB gzipped (mostly react-simple-maps + d3-geo) |

---

## Open issues / follow-ups

- **IPinfo Lite API quota** — free tier is 50k requests/month. With the
  Mongo cache, observed burn rate is comfortably under that on my
  network. An operator with a much wider IP footprint could exhaust
  it; the route falls back to MaxMind-only gracefully but should
  surface a quota warning to the UI.
- **Country grouping is hardcoded to CN only** — TW, GB (with its
  crown dependencies), FR (overseas territories), and others have
  similar atlas-vs-MaxMind mismatches. CN was the urgent one because
  HK has heavy CDN presence; the rest can be added when they actually
  produce visible holes.
- **`renderArcs` recompute on every cache addition** — currently fine
  at 250 arcs but worth profiling if the pool ever grows past ~1000.
  The merge is O(n) and React only diffs whatever changed, but the
  useMemo is invalidated on every precision arrival.
- **Cluster popover sort** — currently by `count` desc. When the cluster
  is mostly benign with one alerting IP, the alerting IP can be 7th in
  the list. Probably want alerting-first then count.
- **Search box doesn't carry into IP info modal** — searching "amazon"
  on the map, then clicking an arc, opens the modal but loses the
  search term. Minor — but the modal could highlight the matched
  field.
- **Map background click sometimes doesn't clear country filter** — if
  the click lands on a country path (not the ocean), the path's
  onClick re-applies the filter instead of clearing. Fixable with
  better event propagation control.

---

## What's still ahead

The detection layers and the operator surface are now both at "real
product" quality. What remains is the demo + report content:

1. **Demo dry-run end-to-end** — Kali VM up, every attack recipe in
   `_docs/KALI_VM_SETUP.md` executed, every alert verified on the
   dashboard, every drill-down path exercised. The world-map view in
   particular has a lot of interactive surface that needs to be shown
   off rather than just described.

2. **Cyber-security narrative depth** — Layer-1 / Layer-2 / Layer-3
   coverage mapped to MITRE techniques. The AlertDetail panel already
   links to MITRE pages; the report fills in the body.

3. **Track C metrics + bench numbers** — journal 014's characterization
   numbers + this entry's latency / throughput numbers feed the
   report's "system performance" section. The geo-pipeline rewrite
   from 2.4s → 250ms is worth its own paragraph as an ADB-course
   exemplar (per-group accumulators replacing a global sort).

4. **The triple-layer + map combination is the demo's emotional peak** —
   the operator sees a port scan land, an arc to a public IP turn red,
   the +N badge climb, the country shading shift to crit colours. The
   "real IDS UI feel" lives in this surface, not in the model metrics.

---

*Detection is settled. The map went from a placeholder choropleth to a
real interactive surface in this stretch — three new backend
aggregation shapes, two new geo enrichment routes, a precision cache
that survives across ticks, and an honest fix to a frame-of-reference
bug in the forensics modal that had been lying in plain sight since
v2. Next step is the demo dry-run.*
