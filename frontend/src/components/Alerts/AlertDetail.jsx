import { useState } from 'react'
import { X, Activity, Layers, ShieldAlert, Network, ThumbsUp, ThumbsDown, GitBranch } from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'
import {
  fmtTime, fmtRelative, fmtNum, fmtBytes, fmtFloat,
} from '../../lib/format'
import MulticlassBar from './MulticlassBar'
import MitreBadge from './MitreBadge'
import { useStore } from '../../lib/store'
import { api } from '../../lib/api'
import { useIpContextMenu } from '../Context/IpContextMenu'

function Section({ icon: Icon, title, hint, children }) {
  return (
    <section>
      <div className="flex items-center gap-2 mb-3">
        <Icon size={13} strokeWidth={1.7} style={{ color: 'var(--color-text-faint)' }} />
        <span
          className="text-[11.5px] font-semibold uppercase tracking-[0.04em]"
          style={{ color: 'var(--color-text-muted)' }}
        >
          {title}
        </span>
        <span className="flex-1 h-px" style={{ background: 'var(--color-divider)' }} />
        {hint && (
          <span className="mono text-[10.5px]" style={{ color: 'var(--color-text-faint)' }}>
            {hint}
          </span>
        )}
      </div>
      {children}
    </section>
  )
}

function Stat({ label, value, dim = false }) {
  return (
    <div>
      <div className="text-[11px] mb-1" style={{ color: 'var(--color-text-faint)' }}>{label}</div>
      <div
        className="mono text-[13px] font-medium"
        style={{ color: dim ? 'var(--color-text-muted)' : 'var(--color-text)' }}
      >
        {value}
      </div>
    </div>
  )
}

export default function AlertDetail({ alert, onClose }) {
  const navigate = useNavigate()
  const updateAlert = useStore((s) => s.alerts.find((a) => a._id === alert?._id))
  const setSelected = useStore((s) => s.setSelectedAlertId)
  const updateAlertFeedback = useStore((s) => s.updateAlertFeedback)
  const openIpMenu = useIpContextMenu()
  const a = updateAlert || alert
  const [pending, setPending] = useState(false)
  const [reason, setReason] = useState(a?.feedback?.reason || '')
  if (!a) return null

  const sev = a.severity || 'LOW'
  const isAttack = a.category && a.category !== 'BENIGN'
  const conf = a.confidence != null ? (a.confidence * 100).toFixed(2) : null
  const binPct = a.binary_attack_prob != null ? (a.binary_attack_prob * 100).toFixed(2) : null
  const fbLabel = a.feedback?.label || null

  async function setFeedback(label) {
    if (pending) return
    setPending(true)
    const cleanReason = reason.trim() || null
    try {
      await api.alerts.setFeedback(a._id, label, cleanReason)
      // Push the new label into the store so the row dot + this
      // detail view re-render with the active state immediately.
      updateAlertFeedback(a._id, {
        label, reason: cleanReason, by: 'operator',
        at: new Date().toISOString(),
      })
    } catch {} finally {
      setPending(false)
    }
  }

  const showMitre = useStore((s) => s.showMitre)
  const close = () => { setSelected(null); onClose?.() }

  return (
    <div
      className="card flex flex-col h-full w-full min-w-0 overflow-hidden"
      data-sev={sev}
      data-severity={sev}
    >
      {/* Header */}
      <div
        className="flex items-start justify-between gap-3 px-6 py-5"
        style={{
          background: 'linear-gradient(180deg, var(--sev-bg), transparent)',
          borderBottom: '1px solid var(--color-divider)',
        }}
      >
        <div className="min-w-0">
          <div className="flex items-center gap-2.5 mb-2 flex-wrap">
            <span className="sev-badge" style={{ height: 26, padding: '0 12px', fontSize: 12 }}>
              <span className="dot" />
              {a.category}
            </span>
            <span
              className="text-[12px] font-medium"
              style={{ color: 'var(--color-text-muted)' }}
            >
              {sev}
            </span>
            {a.decision_signal && (
              <span className="text-[12px]" style={{ color: 'var(--color-text-faint)' }}>
                · {a.decision_signal}
              </span>
            )}
          </div>
          <div className="mono text-[13px] truncate" style={{ color: 'var(--color-text)' }}>
            <Link
              to={`/forensics/${a.src_ip}`}
              onContextMenu={(e) => openIpMenu(e, a.src_ip)}
              style={{ color: 'inherit', textDecoration: 'none' }}
            >
              {a.src_ip}:{a.src_port}
            </Link>
            <span style={{ color: 'var(--color-text-faint)' }}> → </span>
            <Link
              to={`/forensics/${a.dst_ip}`}
              onContextMenu={(e) => openIpMenu(e, a.dst_ip)}
              style={{ color: 'inherit', textDecoration: 'none' }}
            >
              {a.dst_ip}:{a.dst_port}
            </Link>
            <span style={{ color: 'var(--color-text-faint)' }}>
              {' · '}{a.protocol_name}
              {' · '}{fmtTime(a.timestamp || a.timestamp_ms)}
              {' · '}{fmtRelative(a.timestamp_ms)}
            </span>
          </div>
        </div>
        <button
          className="btn btn-ghost shrink-0"
          style={{ width: 32, height: 32, padding: 0 }}
          onClick={close}
          aria-label="close"
        >
          <X size={14} strokeWidth={1.8} />
        </button>
      </div>

      {/* Body */}
      <div
        className="flex-1 min-h-0 overflow-y-auto px-6 py-5"
        style={{ display: 'flex', flexDirection: 'column', gap: 22 }}
      >
        {/* Confidence */}
        {conf && (
          <Section icon={Activity} title="Confidence">
            <div className="grid grid-cols-3 gap-5">
              <Stat label="Calibrated" value={`${conf}%`} />
              <Stat label="Binary attack" value={binPct != null ? `${binPct}%` : '—'} />
              <Stat
                label="K-Means dist."
                value={`${fmtFloat(a.kmeans_distance, 3)}${a.is_anomaly ? ' · anomalous' : ''}`}
              />
            </div>
          </Section>
        )}

        {/* Per-class probability */}
        {a.multiclass_probs && (
          <Section icon={Layers} title="Per-class probability">
            <MulticlassBar
              probs={a.multiclass_probs}
              predictedClass={a.category}
              height={10}
              showLegend
            />
          </Section>
        )}

        {/* MITRE */}
        {showMitre && a.mitre_technique_id && (
          <Section icon={ShieldAlert} title="MITRE ATT&CK">
            <div
              className="inline-flex items-center gap-2.5 px-3 py-2 rounded-lg"
              style={{ background: 'var(--color-info-bg)' }}
            >
              <span
                className="mono font-semibold text-[12.5px]"
                style={{ color: 'var(--color-info-ink)' }}
              >
                {a.mitre_technique_id}
              </span>
              {a.mitre_technique_name && (
                <span className="text-[12px]" style={{ color: 'var(--color-info-ink)' }}>
                  {a.mitre_technique_name}
                </span>
              )}
            </div>
            {a.mitre_description && (
              <p
                className="text-[12.5px] leading-[1.55] mt-2.5 max-w-prose"
                style={{ color: 'var(--color-text-muted)' }}
              >
                {a.mitre_description}
              </p>
            )}
            {a.mitre_tactic && (
              <p
                className="text-[10.5px] uppercase tracking-[0.08em] mt-1"
                style={{ color: 'var(--color-text-faint)' }}
              >
                Tactic · {a.mitre_tactic}
              </p>
            )}
          </Section>
        )}

        {/* Flow stats */}
        {a.flow_stats && (
          <Section
            icon={Network}
            title="Flow statistics"
            hint={a.flow_stats.duration_ms != null
              ? `${fmtNum(Math.round(a.flow_stats.duration_ms))} ms`
              : null}
          >
            <div className="grid grid-cols-3 gap-x-5 gap-y-4">
              <Stat label="Duration" value={
                a.flow_stats.duration_ms != null ? `${fmtNum(Math.round(a.flow_stats.duration_ms))} ms` : '—'
              } />
              <Stat label="Packets" value={fmtNum(a.flow_stats.total_packets)} />
              <Stat label="Bytes" value={fmtBytes(a.flow_stats.total_bytes)} />
              <Stat label="Fwd / Bwd" value={`${fmtNum(a.flow_stats.fwd_packets)} / ${fmtNum(a.flow_stats.bwd_packets)}`} />
              <Stat
                label="SYN / RST / FIN"
                value={`${fmtNum(a.flow_stats.syn_count)} / ${fmtNum(a.flow_stats.rst_count)} / ${fmtNum(a.flow_stats.fin_count)}`}
                dim={!a.flow_stats.syn_count && !a.flow_stats.rst_count && !a.flow_stats.fin_count}
              />
              <Stat
                label="Avg pkt size"
                value={a.flow_stats.total_packets > 0
                  ? `${Math.round(a.flow_stats.total_bytes / a.flow_stats.total_packets)} B`
                  : '—'}
              />
            </div>
          </Section>
        )}
      </div>

      {/* Footer */}
      <div
        className="flex flex-col gap-2 px-5 py-3 shrink-0"
        style={{
          borderTop: '1px solid var(--color-divider)',
          background: 'var(--color-card)',
        }}
      >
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
        <div className="flex items-center gap-2.5">
        <button
          className="btn fb-btn"
          data-state={fbLabel === 'true_positive' ? 'confirmed' : undefined}
          style={{ height: 34, padding: '0 12px', fontSize: 12.5 }}
          onClick={() => setFeedback('true_positive')}
          disabled={pending}
          title={fbLabel === 'true_positive'
            ? 'You confirmed this as a real attack'
            : 'Mark this alert as a true positive'}
        >
          <ThumbsUp size={13} strokeWidth={1.7} />
          {fbLabel === 'true_positive' ? 'Confirmed' : 'Confirm'}
        </button>
        <button
          className="btn fb-btn"
          data-state={fbLabel === 'false_positive' ? 'rejected' : undefined}
          style={{ height: 34, padding: '0 12px', fontSize: 12.5 }}
          onClick={() => setFeedback('false_positive')}
          disabled={pending}
          title={fbLabel === 'false_positive'
            ? 'You marked this as a false positive'
            : 'Mark this alert as a false positive'}
        >
          <ThumbsDown size={13} strokeWidth={1.7} />
          {fbLabel === 'false_positive' ? 'False positive' : 'False positive'}
        </button>
        <button
          className="btn btn-ghost ml-auto"
          style={{ height: 34, padding: '0 12px', fontSize: 12.5 }}
          onClick={() => navigate(`/forensics/${a.src_ip}`)}
        >
          <GitBranch size={13} strokeWidth={1.7} />
          Open in Forensics
        </button>
        </div>
      </div>
    </div>
  )
}
