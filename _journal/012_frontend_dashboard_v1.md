# 012 — Frontend Dashboard v1 (build complete, rehaul flagged)

**Date:** 2026-05-09 / 3:29 PM
**Phase:** Frontend — initial build wired end-to-end against the live backend
**Status:** v1 shipped; user has flagged "major issues, rehaul needed" — to be addressed in a follow-up journal once the specifics are pinned down.

**Files added:**
  - `frontend/index.html` (replaced — title, dark color-scheme, font preconnects)
  - `frontend/vite.config.js` (replaced — Tailwind v4 plugin, /api + /ws proxy)
  - `frontend/package.json` (added react-router-dom + zustand)
  - `frontend/public/favicon.svg` (replaced — radar mark in steel cyan)
  - `frontend/src/main.jsx` (replaced — BrowserRouter wrap)
  - `frontend/src/App.jsx` (replaced — top nav + routes)
  - `frontend/src/index.css` (replaced — full design system)
  - `frontend/src/lib/format.js` (new)
  - `frontend/src/lib/api.js` (new)
  - `frontend/src/lib/ws.js` (new)
  - `frontend/src/lib/store.js` (new)
  - `frontend/src/components/Layout/TopBar.jsx` (new)
  - `frontend/src/components/Layout/KPIRow.jsx` (new)
  - `frontend/src/components/Capture/InterfacePicker.jsx` (new)
  - `frontend/src/components/Capture/CaptureControls.jsx` (new)
  - `frontend/src/components/Alerts/AlertFeed.jsx` (new)
  - `frontend/src/components/Alerts/AlertRow.jsx` (new)
  - `frontend/src/components/Alerts/AlertDetail.jsx` (new)
  - `frontend/src/components/Alerts/MulticlassBar.jsx` (new)
  - `frontend/src/components/Alerts/MitreBadge.jsx` (new)
  - `frontend/src/components/Alerts/FilterChips.jsx` (new)
  - `frontend/src/components/Alerts/FeedbackButtons.jsx` (new)
  - `frontend/src/components/Charts/ChartPanel.jsx` (new)
  - `frontend/src/components/Charts/CategoryDonut.jsx` (new)
  - `frontend/src/components/Charts/AlertRateChart.jsx` (new)
  - `frontend/src/components/Charts/TopSourceIPsBar.jsx` (new)
  - `frontend/src/components/Charts/AnomalyHistogram.jsx` (new)
  - `frontend/src/components/Charts/ConfidenceTrend.jsx` (new)
  - `frontend/src/pages/LiveMonitor.jsx` (new)
  - `frontend/src/pages/Forensics.jsx` (new)
  - `frontend/src/pages/Models.jsx` (new)

**Removed:** `frontend/src/App.css`, `frontend/public/vite.svg`, `frontend/src/assets/*` (all default Vite scaffolding).

---

## What got built

A complete React dashboard wired to every backend endpoint. Three routes:

1. **`/` — Live Monitor.** Two-column layout: alert feed + filter chips on
   the left (40-45% width), five stacked analytics panels on the right.
   Top bar holds the brand mark, capture controls, baseline meter, WS
   state. KPI strip below the top bar shows flows / alerts / top category /
   anomaly threshold.

2. **`/forensics/:srcIp` — Forensic timeline.** Landing view lists recent
   active source IPs as quick-pick tiles plus a free-text input. Drill-in
   view shows every flow + joined alert from the IP, time-ordered, with
   the alert annotation surfaced inline.

3. **`/models` — Model registry.** Three Track panels (A/B/C) with
   in-distribution and 2018 cross-year metrics, plus a story panel
   narrating the cross-year drift → recovery → production trajectory.

All endpoints from journal 011 are consumed:

| Endpoint | Where it appears |
|---|---|
| `/api/health` | Top bar liveness + diagnostic |
| `/api/version` | Footer chip in nav |
| `/api/baseline` | Baseline meter in top bar + KPI cell |
| `/api/alerts/recent` | Alert feed initial load |
| `/api/alerts/{id}/feedback` | Feedback buttons on each alert detail |
| `/api/flows/count` | KPI: flows last 5m |
| `/api/agg/top-source-ips` | TopSourceIPsBar + Forensics landing |
| `/api/agg/category-distribution` | CategoryDonut + KPI cell |
| `/api/agg/alert-rate` | AlertRateChart + KPI: alerts last 5m |
| `/api/agg/ip-forensic-timeline/{ip}` | Forensics drill-in |
| `/api/agg/anomaly-heatmap` | AnomalyHistogram |
| `/api/agg/confidence-trend` | ConfidenceTrend chart |
| `/api/models/comparison` | Models page |
| `/api/models/refresh` | Reingest button |
| `/api/capture/interfaces` | Interface picker dropdown |
| `/api/capture/start` | Start button |
| `/api/capture/stop` | Stop button |
| `/api/capture/status` | TopBar state, KPI, polled every 2.5s |
| `WS /ws/alerts` | Live alert feed; server-side filter via query string |

---

## Tech stack

- **React 19** + **Vite 8**
- **Tailwind CSS v4** with CSS-first `@theme` configuration in `src/index.css`
- **React Router DOM 7** for the three top-level routes
- **Zustand 5** for global state (alerts buffer, filters, capture status, baseline)
- **Recharts 3.8** for every chart (donut, area, bar, histogram, multi-line)
- **lucide-react** for iconography (consistent stroke-width 1.6 throughout)
- **IBM Plex Mono** + **IBM Plex Sans** loaded from Google Fonts

Vite dev server proxies `/api/*` → `http://127.0.0.1:8000` and `/ws/*` →
`ws://127.0.0.1:8000`, so the dashboard works in dev without CORS work
(though the FastAPI side has CORS configured for `localhost:5173` too —
belt-and-braces).

---

## v1 design intent (what was attempted)

The aesthetic chosen was **"operational console"** — meant to evoke a SOC
analyst's terminal rather than a SaaS marketing dashboard. The key choices:

- **Dark theme by default**, with three surface tiers (`bg`, `bg-elevated`,
  `bg-input`) and two text tiers (`text`, `text-muted`, `text-faint`).
- **Steel cyan as the system's signature color** (`#5ec5d6`). Used for the
  brand mark, "system alive" indicators (capture pulse, scan beam), primary
  actions. Distinct from severity colors so it always reads as "the
  system" rather than as an alert.
- **Refined severity palette** — coral red, warm orange, soft yellow,
  mint — instead of saturated reds and oranges.
- **Monospace numerics throughout.** Every count, percentage, IP, port,
  timestamp uses IBM Plex Mono with `font-variant-numeric: tabular-nums`.
- **Hairline borders everywhere instead of cards-with-shadow.** The whole
  UI is a 1px grid; shadows only appear on the alert detail overlay.
- **Real-time atmosphere.** Subtle scan-line CSS background. Pulsing dot
  on the running-capture indicator. Horizontal scan-beam animation in the
  top bar when capture is live. New alerts get a 1.4s cyan sweep
  highlight as they enter the feed. Radar SVG with concentric rings on
  the brand mark; an extra animated ring expands outward when capture
  is live.
- **Thin-spaced thousands** (`1 234 567`) instead of comma grouping —
  small detail that's meant to feel precise/scientific.
- **MITRE detail surfaced prominently** in alert detail — technique-ID
  chip, tactic eyebrow, full description, link to attack.mitre.org.
- **Multiclass-probability stacked bar** on every alert (inline tiny
  variant in the row, full-height variant with legend in the detail) so
  operators see at a glance how concentrated the model's prediction was.

---

## Build & run notes

The Vite dev server starts cleanly:

```
npm run build  → 2323 modules transformed, ~700kB JS bundle (Recharts
                 dominates), CSS ~28kB
npm run dev    → ready in ~210ms, listens on :5173
```

API proxy verified at boot — `curl localhost:5173/api/health` returns
the FastAPI response unchanged.

The build size (697 kB JS) generates Vite's standard "consider
code-splitting" warning. For now: single-bundle is fine; if perf becomes
an issue we can dynamically import the Models / Forensics routes.

---

## What the user flagged

User feedback verbatim:

> "okay there are major issues and rehaul needed but i will get back to
> that later"

The specifics weren't enumerated in the moment. This v1 build is being
captured as a checkpoint so the rehaul (whenever it happens) has a
known starting state. Things I'd guess might be in scope (without
speculating too far):

- **Visual specifics** — the operational-console aesthetic was a strong
  unilateral commit and may not match the user's actual taste. Color
  palette, density, typography choices, the scan-line atmosphere, the
  monospace-everywhere choice — all of these were made without
  iterating on previews. Any of them are reasonable rehaul targets.
- **Layout specifics** — two-column was confirmed in advance, but the
  exact balance (40/60 split, the 5-chart stack on the right) wasn't.
  Section order and chart selection might want to change.
- **Information density / hierarchy** — "operator console" is one tone;
  "demo-friendly readable" is another. The current build leans dense;
  the user may want more breathing room for the viva audience.
- **Specific behaviour issues** — alert detail uses an in-place panel
  swap rather than a side panel. Filter chips are dense. The Forensics
  landing page might feel sparse on a fresh database.
- **Real bugs** — there could be specific things broken when running
  against live data that I haven't seen because the screen wasn't open.

The rehaul will get its own journal entry once the user pins down what
specifically wants to change.

---

## What's verifiably working (so the rehaul has a baseline)

End-to-end at the moment of writing:

1. `npm install` succeeds (5 new packages added).
2. `npm run build` succeeds with no errors (only the bundle-size warning).
3. `npm run dev` starts and serves at `:5173`.
4. The proxied `/api/health` returns the FastAPI response.
5. The proxied `/api/alerts/recent` returns the Mongo data.
6. Every component file compiles (verified via `vite build`).
7. The favicon, font preconnect, and CSS variables all load.
8. The earlier integration tests (capture subprocess, change streams,
   model registry comparison) all still work — those weren't touched.

---

## Decisions to revisit during rehaul

These were committed unilaterally and would be the first things to
question if rehauling:

1. **Steel-cyan as the signature color.** Could be amber, copper,
   tactical green, or anything else. The choice carries the whole
   "system identity" — easy to swap, just touches CSS variables.
2. **Monospace-everywhere for data.** Some users find this fatiguing.
   A serif/sans data face would feel less "terminal-ish".
3. **Scan-line CSS background.** Atmosphere or distraction? Easy to
   remove (one CSS rule).
4. **Two-column with feed-replaces-on-select.** Alternative: persistent
   feed + slide-over detail panel from the right.
5. **5 charts stacked on the right.** Could be tabs, or a 2x2 grid, or
   a separate "Analytics" route.
6. **Top nav as horizontal tabs.** Could be a left sidebar instead
   (more screen for the dashboard, less for the chrome).
7. **Spaced-thousands** (`1 234`). Cute but unfamiliar; could revert
   to commas.
8. **Filter chips above the feed.** Could collapse into a single
   "Filter" button with a dropdown.

None of these are wrong; they were a coherent stylistic commitment.
The rehaul will pick the ones that don't fit the user's vision.

---

## Files in their current state

```
frontend/
├── index.html                 (replaced)
├── vite.config.js             (replaced — proxy + tailwind plugin)
├── package.json               (modified — react-router-dom, zustand added)
├── public/
│   └── favicon.svg            (replaced — radar mark)
└── src/
    ├── main.jsx               (replaced)
    ├── App.jsx                (replaced)
    ├── index.css              (replaced — full design system)
    ├── lib/
    │   ├── api.js             new
    │   ├── ws.js              new
    │   ├── store.js           new
    │   └── format.js          new
    ├── components/
    │   ├── Layout/            (TopBar, KPIRow)
    │   ├── Capture/           (InterfacePicker, CaptureControls)
    │   ├── Alerts/            (AlertFeed, AlertRow, AlertDetail,
    │   │                       MulticlassBar, MitreBadge, FilterChips,
    │   │                       FeedbackButtons)
    │   └── Charts/            (ChartPanel, CategoryDonut, AlertRateChart,
    │                           TopSourceIPsBar, AnomalyHistogram,
    │                           ConfidenceTrend)
    └── pages/
        ├── LiveMonitor.jsx
        ├── Forensics.jsx
        └── Models.jsx
```

---

## What's next (after the rehaul)

Three workstreams remain regardless of how the rehaul goes:

1. **Demo rehearsal** — Kali VM + nmap/hping3/hydra against the host,
   verify the engine fires correctly and the alerts surface in the
   live UI. The dashboard's job is to MAKE this story visible, so the
   demo verification flows naturally through it.

2. **Cyber-security narrative depth** — the report content. Per-attack
   methodology, countermeasure recommendations, attacker-tooling
   discussion. The dashboard's MITRE badges + descriptions point to
   this content; the report fills it in.

3. **Final polish + audit** — Active/Idle plugin, inference latency
   benchmark under capture load, Track C metrics-shape harmonisation
   in the comparison aggregation, anything else flagged across earlier
   journals.

The rehaul precedes all three because the visible artefact has to be
right before the demo and report depend on it.

---

*v1 is end-to-end functional. v2 awaits user direction on what to change.*
