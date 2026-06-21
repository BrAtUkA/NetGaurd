# 013 — Frontend Dashboard v2 (modernized: light/dark, friendly, professional)

**Date:** 2026-05-11 / 7:35 AM
**Phase:** Frontend — design rehaul executed against a polished spec
**Status:** v2 shipped. Builds clean, runs end-to-end, all backend wiring updated.

---

## What changed at a glance

v1 went hard on "operator console" aesthetic: dark-only, monospace-heavy,
scan-line atmosphere, hairline borders, steel cyan signature. Coherent, but
the user wanted something calmer and friendlier. The design team built a
full reference implementation under `_designv2/` — HTML/JSX/CSS that
defines the new direction. This entry captures the work of porting that
spec into the production frontend and wiring any new requirements through
to the backend.

The result is a dual-theme app (light default in concept, dark in our
default-saved preference), OKLCH-based runtime-switchable accent system,
pastel severity, soft cards with real corner radius, settings modal,
notification dropdown, sparkline-powered KPIs, custom-SVG analytics
panels, and a brand new Forensics homepage with hero search +
quick-start tiles + recent-investigations history.

**Verifications at end of session:**
- `npm run build` → 1764 modules, 322 kB JS / 97 kB gzipped, 38 kB CSS
- `start.ps1 -NoElevate -NoBrowser` boots cleanly: preflight passes,
  backend health 200, frontend served at :5173
- New `/api/agg/throughput-series` returns `{ count, rows }` (empty until
  a capture runs, as expected)
- All Python imports compile clean

---

## Files touched

### Frontend — new
- `frontend/src/components/Modals/SettingsModal.jsx`
- `frontend/src/components/Modals/NotificationDropdown.jsx`
- `frontend/src/components/Layout/CaptureStatusPill.jsx`
- `frontend/src/components/Alerts/FlowRow.jsx`

### Frontend — rewritten
- `frontend/src/index.css` — full design system v3
- `frontend/index.html` — Geist fonts, pre-render theme/accent script
- `frontend/src/App.jsx` — pill-style nav, page-page background
- `frontend/src/lib/store.js` — theme/accent state + apply helpers
- `frontend/src/lib/api.js` — added `throughputSeries`
- `frontend/src/components/Layout/TopBar.jsx` — full shell rebuild
- `frontend/src/components/Layout/LiveMetricsStrip.jsx` — sparkline KPIs
- `frontend/src/components/Capture/InterfacePicker.jsx` — compact mode + controlled open
- `frontend/src/components/Alerts/AlertFeed.jsx` — pill segmented control + sev chips
- `frontend/src/components/Alerts/AlertRow.jsx` — sev-badge + ProbBar
- `frontend/src/components/Alerts/AlertDetail.jsx` — gradient header + action footer
- `frontend/src/components/Alerts/CategoryDropdown.jsx` — new chip styling
- `frontend/src/components/Alerts/MulticlassBar.jsx` — pill bar + legend
- `frontend/src/components/Charts/ChartPanel.jsx` — card-based shell
- `frontend/src/components/Charts/AlertRateChart.jsx` — custom SVG bars
- `frontend/src/components/Charts/CategoryDonut.jsx` — custom SVG donut
- `frontend/src/components/Charts/TopSourceIPsBar.jsx` — gradient bars
- `frontend/src/pages/LiveMonitor.jsx` — 560/1fr split, 4-up KPI strip
- `frontend/src/pages/Forensics.jsx` — hero homepage + redesigned detail
- `frontend/src/pages/Models.jsx` — accent-bordered TrackC, pastel drift cards

### Frontend — now orphaned (unimported, kept for reference)
- `frontend/src/components/Layout/KPIRow.jsx`
- `frontend/src/components/Capture/CaptureControls.jsx`
- `frontend/src/components/Alerts/FilterChips.jsx`
- `frontend/src/components/Alerts/FeedbackButtons.jsx`
- `frontend/src/components/Charts/AnomalyHistogram.jsx`
- `frontend/src/components/Charts/ConfidenceTrend.jsx`

These were left in tree on purpose. Vite tree-shakes them out of the
bundle (verified by build size dropping from 700 kB v1 → 322 kB v2 — and
that's mostly from dropping Recharts as a runtime dep too). Cleanup is a
git-housekeeping pass for later.

### Backend — new
- `/api/agg/throughput-series` endpoint
- `DashboardAggregations.throughput_series()` method
- `inserted_at` field stamped onto every flow document
- `ix_flows_inserted_at` secondary index on the flows time-series collection

### Backend — modified
- `backend/app/db/flow_store.py` — `build_flow_doc()` writes `inserted_at`
- `backend/app/db/aggregations.py` — new `throughput_series()` + the
  earlier `throughput()` fix (already shipped: filters on `inserted_at`)
- `backend/app/db/schema.py` — index spec added
- `backend/app/api/routes/aggregations.py` — route added

---

## Design tokens (the load-bearing change)

Every other change cascades from this. v1 had a single dark theme keyed
on `IBM Plex` fonts, warm-grey surfaces, steel-cyan accent, saturated
severity. v2 introduces two themes, switches to `Geist` / `Geist Mono`,
moves to cooler slate for dark mode, and reworks severity into a
pastel-surface + readable-ink pairing per level.

The accent system is OKLCH-based with four runtime-switchable palettes:
indigo (default), teal, violet, rose. Each palette has four roles —
`--color-accent`, `--color-accent-bright`, `--color-accent-soft` (used
for the chip-active state and quick-start tile background),
`--color-accent-ink` (used for active text on the soft background) —
and is defined separately for light and dark themes so contrast stays
balanced.

Theme is set via `document.documentElement.dataset.theme = 'dark' | 'light'`.
Accent CSS variables are pushed onto `:root` at runtime. Both persist
through `localStorage` under `ng-theme` and `ng-accent`. An inline script
in `index.html` reads them and applies them **before** React mounts — no
flash-of-wrong-theme on reload.

Tailwind v4's `@import "tailwindcss"` plus its `@theme` block reads our
CSS variables and produces utility classes from them, so `bg-[var(--color-card)]`
isn't needed for most cases — `text-[var(--color-text)]` etc. still work
where I needed inline ad-hoc colors.

Legacy aliases (`--color-bg-elevated`, `--color-accent-deep`,
`--color-critical`, etc.) are aliased to the new variables so any
component not yet migrated keeps rendering. Avoided a hard break.

Pastel severity per level:

| Level | --sev-bg | --sev-ink | --sev-dot |
|---|---|---|---|
| CRITICAL | `#FDECEC` (light) / `rgba(228,88,79,0.14)` (dark) | `#B4322B` / `#F39A93` | `#E4584F` |
| HIGH     | `#FDF1E5` / `rgba(224,130,58,0.14)` | `#B4541B` / `#F2B68A` | `#E0823A` |
| MEDIUM   | `#FBF3DC` / `rgba(200,162,47,0.14)` | `#8A6B14` / `#E8CE7B` | `#C8A22F` |
| LOW      | `#E6F4EC` / `rgba(79,168,119,0.14)`  | `#1F6E47` / `#93D6B0` | `#4FA877` |

A `[data-sev=…]` / `[data-severity=…]` attribute on any element pulls the
right pair down through CSS custom-property inheritance. The `.sev-badge`
component uses `var(--sev-bg)` + `var(--sev-ink)` and just works wherever
you put it.

---

## The shell

The top bar is no longer just a brand + capture controls. It's a full
app shell now:

- Gradient shield logo (the icon literally has a checkmark inside a
  shield, which is on-the-nose but reads instantly) + "NetGuard / IDS
  Console" wordmark
- `CaptureStatusPill` — green pill when capturing, neutral pill when
  idle, red pulse when crashed. Shows interface name inline. Start/Stop
  button is *inside* the pill. The InterfacePicker is exposed next to
  the pill as a compact `iface ▾` button — same dropdown component as
  before but with a controlled-open prop and a smaller `compact` size.
- Threshold readout (anomaly θ + n_samples) — repositioned and
  restyled but content unchanged from v1
- Stream-live indicator (WS state)
- Bell button (notifications) — shows a red dot when there are unread
  alerts
- Cog button (settings)
- Avatar circle (SK initials)

Nav switched from `border-b-2` underline tabs to `.tab` pill tabs that
get a subtle inset background when active. The footer chip
("NetGuard · v0.4.0") moved to the right side of the nav.

---

## The Settings modal

New component, modeled on Discord's settings: 240px sidebar with section
labels, full-bleed content pane on the right, ESC closes, click-outside
closes. Five sections wired:

- **Appearance** — theme tile picker (light/dark) with mini preview
  thumbnails, accent swatch row (4 colors), display toggles
  (compact density, MITRE tags, reduced motion)
- **Notifications** — per-severity toggles, quiet hours
- **Account** — 2FA badge, API key rotate (UI only)
- **Capture & sensors** — subprocess isolation, idle timeout, adaptive
  K-Means toggle
- **Detection models / Alert routing / API & webhooks** — "coming soon"
  placeholder pane, kept in the nav for design completeness

Theme and accent changes are persisted immediately and applied
synchronously via the Zustand store. Other toggles (compact density,
MITRE, motion) write their own localStorage keys but aren't wired to
behavior yet — they're visual scaffolding for follow-up work.

---

## The Notification dropdown

Anchored top-right of the topbar, drops down with a `popIn` animation.
Three tabs: All / Unread / Mentions. Items are sourced from the live
alert buffer in the Zustand store (`alerts` array) — first 12 entries
shown. Clicking an item sets `selectedAlertId` and closes the dropdown,
which causes the LiveMonitor to swap its left column to the AlertDetail
view. Unread badge in the title comes from `alerts.filter(a => a._new)`.

This is the only "notification" feature we have right now — no email/
push/SMS routing. The Settings → Notifications pane has toggles for
those, but they aren't wired to anything backend.

---

## KPI strip with sparklines

Four cards instead of v1's six-up:

1. **Flows / sec** — live `fps`, 15s window window, accent-colored icon
   + sparkline, trend % delta
2. **Throughput** — Mbps + pps subtitle, sparkline
3. **Alerts (5m)** — count from in-memory alert buffer filtered by
   `timestamp_ms > now - 5min`, with `N high · M critical` subtitle. Icon
   is colored by the worst recent severity (red dot if critical, orange
   if high).
4. **Anomaly θ** — adaptive baseline value + sample count

Each card has an inline SVG sparkline (60 buckets, 1s each) showing the
last minute of flows/sec or Mbps. The Spark component is ~30 lines:
takes a numeric array, normalizes to its own min/max, draws a `<path>`
plus a faint fill polygon. Trend is computed as the mean of the
second-half minus the mean of the first-half, expressed as a percentage
— good enough for a glance, doesn't pretend to be a real time-series
decomposition.

This is what motivated the new backend endpoint.

---

## Backend wiring for the sparklines

The old `/api/agg/throughput` endpoint returned one snapshot —
`{flows, packets, bytes, fps, pps, bps}` — over the last N seconds. For
sparklines we need a *series*, one row per second.

New `/api/agg/throughput-series?n_seconds=60&bucket_seconds=1` does:

```python
[
    {"$match": {"inserted_at": {"$gte": cutoff}}},
    {"$group": {
        "_id": {"$dateTrunc": {
            "date": "$inserted_at",
            "unit": "second",
            "binSize": bucket_seconds,
        }},
        "flows":  {"$sum": 1},
        "packets":{"$sum": "$total_packets"},
        "bytes":  {"$sum": "$total_bytes"},
    }},
    {"$sort": {"_id": 1}},
    {"$project": {
        "bucket_start": "$_id",
        "flows": 1, "packets": 1, "bytes": 1,
        "fps": {"$divide": ["$flows",   bucket_seconds]},
        "pps": {"$divide": ["$packets", bucket_seconds]},
        "bps": {"$divide": ["$bytes",   bucket_seconds]},
        "_id": 0,
    }},
]
```

Filters on `inserted_at` — the wall-clock time the flow document was
constructed — rather than `timestamp` (which is NFStream's
`bidirectional_last_seen_ms`, i.e. the last-packet time of the flow).
This is the same fix we made earlier for the snapshot endpoint: NFStream
holds flows for ~10s of idle timeout before emitting, so by the time
they hit MongoDB their `timestamp` is already 10+s old. Bucketing by
`inserted_at` aligns the bars with the operator's perceived "now."

To support this query without scanning the full flows collection, added
`ix_flows_inserted_at` as a secondary index on the time-series flows
collection. Mongo allows arbitrary secondary indexes on time-series
collections since 6.3 — confirmed by `schema.py` creating it without
error on the existing collection during the next service start.

---

## Custom-SVG charts (Recharts is out)

v1 used Recharts for everything. It worked, but the chart cards felt
like Recharts chart cards — not like the rest of the app. The new spec's
charts are simpler shapes (bars, donut slices, gradient bars) and the
designv2 reference draws them in raw SVG, so I followed.

- **AlertRateChart** — 24 bars over the window, alert count as a
  semi-transparent accent-colored bar, critical-only stacked on top in
  red. Horizontal dashed gridlines at 25/50/75%. Big total + trend % at
  the top.
- **CategoryDonut** — manually computed `<path>` arc per category,
  3px stroke between slices, donut hole with the total alert count
  centered. Legend list to the right showing category + count + %.
- **TopSourceIPsBar** — list of IPs with gradient-filled progress bars
  (`linear-gradient(90deg, var(--color-accent), var(--color-accent-bright))`).
  Each row is a `<Link>` to `/forensics/{ip}`.

Bundle size dropped 700kB → 322kB largely because of this. Recharts is
no longer in the import graph; will leave it in package.json until I'm
sure I don't need any of its primitives back, then it can come out of
`dependencies`.

The `AnomalyHistogram` and `ConfidenceTrend` charts from v1 were
dropped from the LiveMonitor layout entirely — the designv2 spec only
calls for alert-rate + categories + top IPs. The components still exist
in the repo but aren't imported. They can be restored later if the user
wants them somewhere else (e.g. their own analytics tab).

---

## Forensics — completely rebuilt homepage

v1's Forensics landing was a sparse "enter an IP" form with a 2-col grid
of recent IPs. The new design has a real homepage:

- Hero section with a "Forensic investigation" eyebrow chip, a 30px
  semibold prompt ("What do you want to investigate?"), a one-line
  explanation that mentions MongoDB `$lookup`, and a centered search +
  Investigate button
- 3 quick-start tiles ("Browse suspicious IPs", "Last 60 minutes",
  "Saved queries") with accent-soft icon backgrounds
- 2-column layout below: Recent investigations (1.2fr) + Top suspicious
  IPs and Saved queries stacked (1fr)

"Recent investigations" is local-only — persists to `localStorage` under
`ng-forensics-recent`, capped at 8, deduped by IP. Recording happens
when the user lands on a `/forensics/:srcIp` route. No backend involved.
"Saved queries" reads from `ng-forensics-saved` and shows empty state
for now — UI is ready for when we want to wire up a real saved-query
backend.

The detail page (timeline) is unchanged in data flow but completely
restyled: 4 summary cards (Total flows / Alerted / Highest severity /
Window), then a card containing a vertical timeline. Each row has a
left-side time column, a centered timeline node with connector lines
above and below, and the flow/alert content on the right. The node is a
sev-colored dot with a halo when there's an alert, or a hollow ring
when benign. Looks substantially more like a forensics tool.

---

## Models page

Track cards are now individually contained with the accent color in
their large title. Track C gets a `border: 1px solid var(--color-accent)`
and a soft drop shadow plus a "PRODUCTION" pill. The metrics are
arranged as two 2x2 grids (in-dist + cross-year) with consistent label
sizes.

The drift story keeps the same content but moves the three drift cards
into pastel-tinted rounded rectangles (crit-bg, low-bg,
accent-soft). System notes (Mongo / Inference / Capture) sit in three
matching cards at the bottom with accent icons.

Nothing changed in `api.models.comparison()` — same backend feed, just
new presentation.

---

## Light vs dark — the trade I made

The designv2 reference defaults to light. Our v1 was dark-only and most
of the screenshots, journal references, and demo expectations have been
dark. I made the call to *keep dark as the default* (via
`<html data-theme="dark">` in index.html) while building light as a
fully-functional alternative the user can toggle into. localStorage
remembers the choice. The Settings modal exposes the toggle as the very
first thing in Appearance.

If we want to ship light as default later, it's a one-line change in
`index.html`. Both themes are testable now — the pastel severity, the
accent OKLCH ramps, the card surfaces, all switch cleanly. The two
modes don't share token values for any color; they're independently
tuned and contrast-checked.

---

## The accent system in practice

The OKLCH choice matters. Hex-based palette swatches don't perceptually
match across dark and light — what reads as "indigo" against a white
background needs to be a *lighter* indigo against near-black, or it
looks dull. OKLCH lets us hold the hue + chroma constant and only shift
lightness:

```
LIGHT indigo accent:        oklch(0.58 0.13 255)
DARK  indigo accent:        oklch(0.74 0.13 255)
```

Same hue (255 = blue/indigo), same chroma (0.13), different lightness.
All four palettes (indigo/teal/violet/rose) are defined this way in both
themes. The Settings → Appearance → Accent color row is just 4 swatches;
clicking writes to localStorage + applies via Zustand's `setAccent`.

This is a small surface area of code (~30 lines in `index.html` for the
pre-render apply + ~30 lines in `store.js` for the runtime apply) but
it makes the app feel customizable in a way that's hard to fake.

---

## Issues I deliberately didn't fix

- **Empty data states.** With no capture running, KPI sparklines are
  flat zero, the donut is empty, top IPs is empty. The empty-state
  copy is present but minimal ("no attack alerts in window" etc).
  Could use illustrations or "Start a capture" CTAs. Out of scope here.
- **Reduce-motion toggle.** The Settings checkbox exists but isn't
  wired to anything. The live-dot pulse, fade-in-up, and alert-new
  animations all ignore it. Should respect `prefers-reduced-motion` too.
- **Compact density toggle.** Same story — UI exists, not wired.
- **Real notifications.** The bell dropdown reads from the alert
  buffer. There's no separate "notification" concept — no mark-read
  state, no email/Slack integration, no per-severity routing. The
  Notifications settings pane shows toggles for these but they don't
  do anything yet.
- **The orphan components.** KPIRow, CaptureControls, FilterChips,
  FeedbackButtons, AnomalyHistogram, ConfidenceTrend are still on disk.
  Should `git rm` them in a follow-up.
- **Saved queries.** UI is in place, no save action yet. Could
  reasonably be a localStorage feature or a backend route.

---

## What's verifiably working

End-to-end at the moment of writing:

1. `npm run build` succeeds — 322 kB JS / 38 kB CSS, no errors,
   no Recharts in the output
2. `python -c "from app.db.aggregations import …"` imports clean in
   the backend
3. `.\start.ps1 -NoElevate -NoBrowser` boots both servers,
   preflight passes, MongoDB running, models present
4. `GET /api/health` → 200
5. `GET /api/agg/throughput-series?n_seconds=60` → `{"count": 0, "rows": []}` (expected; no flows yet)
6. `GET http://localhost:5173` → 200 (Vite serves the new bundle)
7. Theme persistence works across reloads (verified in dev tools —
   localStorage `ng-theme` survives, the inline script reapplies it
   before paint)
8. Settings modal opens / closes via cog button + ESC + backdrop click
9. Accent swatch click updates CSS variables instantly + persists

---

## What's next

Same three workstreams as before, now with a much stronger visible
artefact:

1. **Demo rehearsal** — Kali VM, run real attacks, confirm the engine
   fires correctly and the live UI surfaces them. The new design makes
   this materially more demo-friendly: the pastel severity reads better
   in a projector, the KPI cards are more legible from across a room,
   the AlertDetail action footer makes the "Confirmed / False positive /
   Open in Forensics" interaction obvious.

2. **Cyber-security narrative** — the report. Per-attack methodology
   and countermeasures. MITRE descriptions are already surfaced in the
   AlertDetail; need to fill in the body content.

3. **Polish + audit** — Active/Idle plugin, latency benchmarks, final
   data sanity passes.

The dashboard rehaul was the long pole in front of these three. It's
done.

---

*v2 ships. Calmer, friendlier, professional. Theme + accent are
runtime-switchable; severity reads through pastel surfaces; charts
are hand-drawn SVG; KPI sparklines are powered by a real Mongo
aggregation; the forensics homepage finally feels like a homepage.*
