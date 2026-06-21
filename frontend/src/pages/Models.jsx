import { useEffect, useState } from 'react'
import { Layers, RefreshCw, Database, Cpu, GitBranch, ShieldCheck, Activity, ChevronRight } from 'lucide-react'
import { api } from '../lib/api'
import { fmtPct, fmtFloat } from '../lib/format'

const TRACK_LABELS = {
  A: { name: 'Track A', tagline: 'Baseline · CICIDS-2017 only', accent: 'var(--color-text-muted)',
       summary: 'The starting point — clean baseline XGBoost trained on a single CIC-IDS-2017 split. Demonstrates lab-perfect accuracy and exposes the cross-year drift problem (collapses on 2018 data).' },
  B: { name: 'Track B', tagline: 'Recovery · 2017 + 2018 combined + Optuna', accent: 'var(--color-med-dot)',
       summary: 'Recovery iteration. Combined-corpus training with Optuna hyperparameter search + Gaussian noise augmentation. Brings 2018 F1 back from the 39% drift floor.' },
  C: { name: 'Track C', tagline: 'Production · all data + rare-class boost + adaptive baseline', accent: 'var(--color-high-dot)',
       summary: 'Pre-Track-D production model. Trained on every available day with rare-class weighting; ships with the live adaptive K-Means baseline that recomputes anomaly thresholds from observed local benign traffic every 5 minutes.' },
  D: { name: 'Track D', tagline: 'Real-world · home benign + 10 contextual features', accent: 'var(--color-accent)',
       summary: 'Current production. 71-feature model: 61 CIC features + 10 contextual (FlowContextTracker) + LAN-topology flags. Trained on 124k home benign flows alongside CIC-2017+2018 attacks. Calibrated thresholds target ≤0.5% home false-positive rate. Falls back to layered detection (K-Means anomaly + behavioral aggregator) when per-flow ML can\'t decide.' },
}

const TRACK_BADGES = {
  A: { label: 'BASELINE', bg: 'var(--color-card-2)', fg: 'var(--color-text-muted)' },
  B: { label: 'RECOVERY', bg: 'var(--color-med-bg)', fg: 'var(--color-med-ink)' },
  C: { label: 'LEGACY',   bg: 'var(--color-high-bg)', fg: 'var(--color-high-ink)' },
  D: { label: 'PRODUCTION', bg: 'var(--color-accent-soft)', fg: 'var(--color-accent-ink)' },
}

const STORY_BULLETS = [
  'CIC-IDS-2017 captures attacks against a known lab subnet — flat /24, no NAT, microsecond RTTs.',
  'CIC-IDS-2018 was captured at the same lab a year later with a refreshed topology and new attack variants.',
  'A model that overfits 2017 collapses on 2018: the input distribution drifted even within the same lab.',
  'The same distribution-shift problem appears, magnified, when we leave the lab entirely and run against real home internet traffic.',
  'Track D adds real-world home benign data + contextual features to address this. It still has limits on the per-flow path (documented honestly) — which is why the production system uses layered detection.',
]

const SYSTEM_LAYERS = [
  {
    n: 1, title: 'Per-flow ML', icon: Layers,
    body: 'XGBoost binary attack-gate + multiclass attack-type classifier with isotonic calibration. Active model selected via Settings → Detection.',
    metric: 'Inference: ~1.4ms median, ~650 flows/sec throughput',
  },
  {
    n: 2, title: 'K-Means anomaly', icon: Activity,
    body: 'Unsupervised novelty detector. 8 clusters fit on the combined benign manifold; flows beyond p99 distance trigger as anomalous. Threshold tuned per-track during training.',
    metric: 'Catches attack bursts the per-flow ML misses on out-of-distribution traffic',
  },
  {
    n: 3, title: 'Behavioral aggregator', icon: GitBranch,
    body: 'MongoDB aggregation pipelines run every 6s against the rolling 60s flow window. Four rules: PortScan, DDoS, Aggressive-outbound, ConcentratedBurst.',
    metric: '2.5 ms median tick; near-zero false positives at tuned thresholds',
  },
]


export default function Models() {
  const [rows, setRows] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  async function load() {
    try {
      const r = await api.models.comparison()
      setRows(r.rows || [])
      setError(null)
    } catch (e) { setError(String(e.message || e)) }
  }
  useEffect(() => { load() }, [])

  async function refresh() {
    setBusy(true)
    try { await api.models.refresh(); await load() }
    catch (e) { setError(String(e.message || e)) }
    finally { setBusy(false) }
  }

  const a = rows?.find((r) => r.track === 'A')
  const b = rows?.find((r) => r.track === 'B')
  const c = rows?.find((r) => r.track === 'C')
  const d = rows?.find((r) => r.track === 'D')

  return (
    <div className="h-full overflow-y-auto" style={{ background: 'var(--color-bg-page)' }}>
      <div className="max-w-[1280px] mx-auto px-7 py-8">

        {/* ============== HEADER ============== */}
        <div className="flex items-start justify-between mb-8">
          <div>
            <div className="flex items-center gap-2.5 mb-1.5">
              <Layers size={16} strokeWidth={1.7} />
              <h2 className="text-[22px] font-semibold m-0" style={{ letterSpacing: '-0.02em' }}>
                Model registry
              </h2>
            </div>
            <p className="text-[14px] m-0 max-w-[720px]" style={{ color: 'var(--color-text-muted)', lineHeight: 1.6 }}>
              Four trained iterations of the NetGuard detection model, stored in MongoDB as a versioned
              registry. The progression — Baseline → Recovery → Legacy → Production — is the project's
              core academic story about cross-distribution generalisation in network ML.
            </p>
          </div>
          <button onClick={refresh} disabled={busy} className="btn">
            <RefreshCw size={13} strokeWidth={1.7} className={busy ? 'animate-spin' : ''} />
            Reingest from disk
          </button>
        </div>

        {error && (
          <div className="card mb-4 px-4 py-3 mono text-[12px]"
               style={{ color: 'var(--color-crit-ink)' }}>
            {error}
          </div>
        )}
        {!rows && !error && (
          <div className="text-[11px] mono uppercase tracking-[0.12em] mt-8"
               style={{ color: 'var(--color-text-faint)' }}>
            loading registry…
          </div>
        )}

        {rows && rows.length > 0 && (
          <>
            {/* ============== TRACK CARDS — 2x2 GRID ============== */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-8">
              {[a, b, c, d].filter(Boolean).map((row) => (
                <TrackCard key={row.track} row={row} highlight={row.track === 'D'} />
              ))}
            </div>

            {/* ============== CROSS-YEAR DRIFT STORY ============== */}
            <div className="card mb-6">
              <div className="card-hd">
                <span className="card-hd-title">The cross-distribution story</span>
                <GitBranch size={14} strokeWidth={1.7} style={{ color: 'var(--color-text-faint)' }} />
              </div>
              <div className="px-6 py-6">
                <p
                  className="text-[14px] m-0 max-w-[760px]"
                  style={{ color: 'var(--color-text-muted)', lineHeight: 1.7 }}
                >
                  Every model on this page is excellent at recognising attacks <em>that look like its training set</em>.
                  The interesting research question is what happens when the input distribution shifts — even subtly.
                </p>

                <ul
                  className="mt-4 m-0 p-0 max-w-[760px] space-y-2.5"
                  style={{ listStyle: 'none' }}
                >
                  {STORY_BULLETS.map((b, i) => (
                    <li key={i} className="flex items-start gap-2.5 text-[13px]"
                        style={{ color: 'var(--color-text-muted)', lineHeight: 1.65 }}>
                      <ChevronRight
                        size={14}
                        strokeWidth={2}
                        style={{ color: 'var(--color-accent)', flexShrink: 0, marginTop: 3 }}
                      />
                      <span>{b}</span>
                    </li>
                  ))}
                </ul>

                <div className="grid grid-cols-3 gap-3.5 mt-7">
                  <DriftCard
                    label="Track A on 2018 holdout"
                    value={fmtPct(a?.xgboost_f1_binary_2018)}
                    sub="drift collapse — model overfit 2017"
                    tone="crit"
                  />
                  <DriftCard
                    label="Track B on 2018 holdout"
                    value={fmtPct(b?.xgboost_f1_binary_2018)}
                    sub="recovered via combined corpus + tuning"
                    tone="low"
                  />
                  <DriftCard
                    label="Track D on 2018 binary"
                    value={fmtPct(d?.v2_2018_binary_f1)}
                    sub="contextual features + home benign training"
                    tone="info"
                  />
                </div>

                <p
                  className="text-[14px] mt-6 m-0 max-w-[760px]"
                  style={{ color: 'var(--color-text-muted)', lineHeight: 1.7 }}
                >
                  Track A's 99.4% in-distribution score collapsed to {fmtPct(a?.xgboost_f1_binary_2018)} on
                  CIC-IDS-2018 — proof that a model trained on one lab capture doesn't transfer cleanly
                  to another. Track B/C recovered via combined training. Track D extended the same
                  thinking to the harder cross-distribution case (lab → home network) by training on
                  124k flows of real home benign traffic and adding ten contextual features that
                  encode aggregate behaviour the per-flow model couldn't see.
                </p>
              </div>
            </div>

            {/* ============== ARCHITECTURE: 3 DETECTION LAYERS ============== */}
            <div className="card mb-6">
              <div className="card-hd">
                <span className="card-hd-title">Production detection architecture</span>
                <ShieldCheck size={14} strokeWidth={1.7} style={{ color: 'var(--color-text-faint)' }} />
              </div>
              <div className="px-6 py-5">
                <p
                  className="text-[14px] m-0 max-w-[760px]"
                  style={{ color: 'var(--color-text-muted)', lineHeight: 1.65 }}
                >
                  No single detector is sufficient for real network traffic. NetGuard uses three
                  complementary layers; an alert can fire from any of them, and the dashboard
                  surfaces which layer caught each one via the <span className="mono" style={{ color: 'var(--color-text)' }}>decision_signal</span> field.
                </p>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-5">
                  {SYSTEM_LAYERS.map((l) => (
                    <div key={l.n} className="card" style={{ padding: 18 }}>
                      <div className="flex items-center gap-2 mb-2.5">
                        <span
                          className="inline-flex items-center justify-center text-[11px] font-semibold w-6 h-6 rounded-full"
                          style={{ background: 'var(--color-accent-soft)', color: 'var(--color-accent-ink)' }}
                        >
                          {l.n}
                        </span>
                        <l.icon size={14} strokeWidth={1.7} style={{ color: 'var(--color-accent)' }} />
                        <span className="text-[13.5px] font-semibold">{l.title}</span>
                      </div>
                      <p className="text-[12.5px] m-0 mb-2.5"
                         style={{ color: 'var(--color-text-muted)', lineHeight: 1.6 }}>
                        {l.body}
                      </p>
                      <div className="mono text-[10.5px] pt-2"
                           style={{ color: 'var(--color-text-faint)', borderTop: '1px solid var(--color-divider)' }}>
                        {l.metric}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* ============== SYSTEM NOTES ============== */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <SystemNote icon={Database} title="MongoDB"
                text="Single-node replica set (rs0). 4 collections (flows, alerts, model_runs, local_baseline), 12 indexes including a time-series index on inserted_at. Change streams push alerts to the dashboard WebSocket within milliseconds. Time-series flows TTL after 24h; alerts kept 7 days."
              />
              <SystemNote icon={Cpu} title="Inference engine"
                text="Python + scikit-learn imputer/scaler + XGBoost multi-class + XGBoost binary gate + isotonic calibrators + K-Means anomaly. Wrapped in a stateful FlowContextTracker for Track D's contextual features. Subprocess-isolated so a capture crash can't take down the API."
              />
              <SystemNote icon={GitBranch} title="Capture"
                text="NFStream on Npcap (Windows) / libpcap (Linux). Four custom NFStream plugins recover 17% of model-importance otherwise zero-filled. 88.4% feature coverage against CIC's 78-feature contract. Demo mode bypasses capture entirely by replaying recorded data."
              />
            </div>
          </>
        )}
      </div>
    </div>
  )
}


// =====================================================================
// Track card — handles BOTH Track A/B/C (legacy metrics.json shape)
// AND Track D (validation gates shape).
// =====================================================================

function TrackCard({ row, highlight }) {
  const meta = TRACK_LABELS[row.track] || { name: `Track ${row.track}`, tagline: '', accent: 'var(--color-text)', summary: '' }
  const badge = TRACK_BADGES[row.track]
  const isD = row.track === 'D'

  // Pick metrics depending on whether this is a legacy track or Track D
  const metrics = isD ? buildTrackDMetrics(row) : buildLegacyMetrics(row)

  return (
    <div
      className="card"
      style={{
        padding: 0,
        overflow: 'hidden',
        border: highlight ? '1px solid var(--color-accent)' : '1px solid var(--color-border)',
        boxShadow: highlight
          ? '0 1px 2px rgba(28,27,26,0.04), 0 18px 32px -12px rgba(53,95,220,0.20)'
          : 'var(--sh-xs)',
      }}
    >
      <div className="px-6 pt-5 pb-4"
           style={{ borderBottom: '1px solid var(--color-divider)' }}>
        <div className="flex items-start justify-between gap-3 mb-2">
          <div className="flex-1 min-w-0">
            <div className="flex items-baseline gap-2.5 flex-wrap">
              <span
                className="font-semibold"
                style={{ fontSize: 22, letterSpacing: '-0.02em', color: meta.accent }}
              >
                {meta.name}
              </span>
              {badge && (
                <span
                  className="px-2 py-[2px] rounded-full text-[10px] font-semibold"
                  style={{
                    background: badge.bg, color: badge.fg,
                    letterSpacing: '0.04em',
                  }}
                >
                  {badge.label}
                </span>
              )}
              {row.validation_passed === true && (
                <span
                  className="text-[10.5px] mono px-1.5 py-[2px] rounded-full"
                  style={{ background: 'var(--color-low-bg)', color: 'var(--color-low-ink)' }}
                  title="Track D validation gates V1-V8 all passed"
                >
                  ✓ validated
                </span>
              )}
            </div>
            <div className="text-[12.5px] mt-1" style={{ color: 'var(--color-text-muted)' }}>
              {meta.tagline}
            </div>
          </div>
          {row.trained_at && (
            <div className="mono text-[10.5px] shrink-0" style={{ color: 'var(--color-text-faint)' }}>
              {String(row.trained_at).split('T')[0]}
            </div>
          )}
        </div>
        <p
          className="text-[12.5px] m-0 mt-1"
          style={{ color: 'var(--color-text-muted)', lineHeight: 1.55 }}
        >
          {meta.summary}
        </p>
      </div>

      <div className="px-6 py-5">
        <div className="eyebrow mb-3">{isD ? 'Validation gates' : 'In-distribution metrics'}</div>
        <div className="grid grid-cols-2 gap-4">
          {metrics.indist.map((m) => (
            <Metric key={m.label} label={m.label} value={m.value} hi={m.hi} sub={m.sub} />
          ))}
        </div>

        {metrics.cross.length > 0 && (
          <>
            <div className="eyebrow mt-5 mb-3">
              {isD ? 'Real-world' : 'Cross-year · CIC-IDS-2018'}
            </div>
            <div className="grid grid-cols-2 gap-4">
              {metrics.cross.map((m) => (
                <Metric key={m.label} label={m.label} value={m.value} hi={m.hi} sub={m.sub} />
              ))}
            </div>
          </>
        )}

        <div
          className="mt-5 pt-3 mono text-[10.5px] flex items-center justify-between"
          style={{ borderTop: '1px solid var(--color-divider)', color: 'var(--color-text-faint)' }}
        >
          <span>{row.n_features ? `${row.n_features} features` : ''}{row.n_classes ? ` · ${row.n_classes} classes` : ''}</span>
          {row.trained_runtime_seconds && (
            <span>trained in {Math.round(row.trained_runtime_seconds / 60)} min</span>
          )}
        </div>
      </div>
    </div>
  )
}


function buildLegacyMetrics(row) {
  return {
    indist: [
      { label: 'Accuracy',  value: fmtPct(row.xgboost_acc_indist), hi: true },
      { label: 'F1 macro',  value: fmtPct(row.xgboost_f1_macro_indist), hi: true },
      { label: 'Recall',    value: fmtPct(row.binary_recall_indist) },
      { label: 'Precision', value: fmtPct(row.binary_precision_indist) },
    ],
    cross: [
      { label: 'Accuracy',  value: fmtPct(row.xgboost_acc_2018), hi: (row.xgboost_acc_2018 || 0) > 0.7,
        sub: row.xgboost_acc_2018 == null ? 'no eval data' : null },
      { label: 'F1 binary', value: fmtPct(row.xgboost_f1_binary_2018), hi: (row.xgboost_f1_binary_2018 || 0) > 0.7,
        sub: row.xgboost_f1_binary_2018 == null ? 'no eval data' : null },
    ],
  }
}


function buildTrackDMetrics(row) {
  return {
    indist: [
      { label: 'Attack F1 macro',
        value: fmtPct(row.v1_indist_attack_f1), hi: (row.v1_indist_attack_f1 || 0) > 0.9 },
      { label: 'PortScan recall',
        value: fmtPct(row.v4_portscan_recall), hi: (row.v4_portscan_recall || 0) > 0.85 },
      { label: 'DDoS recall',
        value: fmtPct(row.v5_ddos_recall), hi: (row.v5_ddos_recall || 0) > 0.85 },
      { label: 'Calibration error',
        value: row.v7_ece != null ? `${(row.v7_ece * 100).toFixed(3)}%` : '—',
        hi: (row.v7_ece || 0) < 0.05, sub: 'Expected Calibration Error' },
    ],
    cross: [
      { label: '2018 binary F1',
        value: fmtPct(row.v2_2018_binary_f1), hi: (row.v2_2018_binary_f1 || 0) > 0.8 },
      { label: 'Home benign FP',
        value: row.v3_home_fp_rate != null ? `${(row.v3_home_fp_rate * 100).toFixed(2)}%` : '—',
        hi: (row.v3_home_fp_rate || 1) < 0.01, sub: 'Lower is better' },
      { label: 'Inference p99',
        value: row.v6_inference_p99_ms != null ? `${row.v6_inference_p99_ms.toFixed(1)} ms` : '—',
        hi: (row.v6_inference_p99_ms || 999) < 60 },
      { label: 'Gates passed',
        value: row.validation_passed ? 'V1–V8 ✓' : 'partial',
        hi: row.validation_passed === true },
    ],
  }
}


function Metric({ label, value, hi, sub }) {
  return (
    <div>
      <div className="text-[11px] mb-1" style={{ color: 'var(--color-text-faint)' }}>{label}</div>
      <div className="kpi-value"
           style={{ fontSize: 18, color: hi ? 'var(--color-text)' : 'var(--color-text-muted)' }}>
        {value}
      </div>
      {sub && (
        <div className="mono text-[9.5px] mt-0.5" style={{ color: 'var(--color-text-faint)' }}>
          {sub}
        </div>
      )}
    </div>
  )
}


function DriftCard({ label, value, sub, tone }) {
  const colorMap = {
    crit: 'var(--color-crit-ink)',
    low:  'var(--color-low-ink)',
    info: 'var(--color-accent-ink)',
  }
  const bgMap = {
    crit: 'var(--color-crit-bg)',
    low:  'var(--color-low-bg)',
    info: 'var(--color-accent-soft)',
  }
  return (
    <div style={{ padding: 18, borderRadius: 12, background: bgMap[tone] }}>
      <div className="eyebrow mb-2" style={{ color: colorMap[tone], opacity: 0.85 }}>
        {label}
      </div>
      <div className="kpi-value" style={{ fontSize: 30, color: colorMap[tone] }}>
        {value}
      </div>
      <div className="text-[11.5px] mt-1.5" style={{ color: colorMap[tone], opacity: 0.75 }}>
        {sub}
      </div>
    </div>
  )
}


function SystemNote({ icon: Icon, title, text }) {
  return (
    <div className="card" style={{ padding: 18 }}>
      <div className="flex items-center gap-2 mb-2.5">
        <Icon size={14} strokeWidth={1.7} style={{ color: 'var(--color-accent)' }} />
        <span className="text-[13px] font-semibold">{title}</span>
      </div>
      <p className="text-[12.5px] m-0" style={{ color: 'var(--color-text-muted)', lineHeight: 1.6 }}>
        {text}
      </p>
    </div>
  )
}
