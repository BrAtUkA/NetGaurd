import { useState } from 'react'
import { X, Activity, Network, ThumbsUp, ThumbsDown, GitBranch, Cpu } from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'
import {
  fmtTime, fmtRelative, fmtNum, fmtBytes, fmtFloat,
} from '../../lib/format'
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

// Flow detail card — mirrors AlertDetail's layout but renders the
// flow-document shape (no multiclass_probs, no MITRE, no severity
// chain). Adds Confirmed / False buttons so the operator can label
// whether the model's BENIGN call was correct.
//
// onFeedbackChange(flowId, feedbackDoc) lets the parent (AlertFeed)
// patch its accumulated buffer so the row dot stays in sync and a
// re-open of the same row reflects the saved state.
export default function FlowDetail({ flow, onClose, onFeedbackChange }) {
  const navigate = useNavigate()
  const openIpMenu = useIpContextMenu()
  const [feedback, setFeedback] = useState(flow?.feedback?.label || null)
  const [reason, setReason] = useState(flow?.feedback?.reason || '')
  const [pending, setPending] = useState(false)
  const [err, setErr] = useState(null)

  if (!flow) return null

  const isAttack = flow.category && flow.category !== 'BENIGN'
  const conf = flow.confidence != null ? (flow.confidence * 100).toFixed(2) : null
  const binPct = flow.binary_attack_prob != null
    ? (flow.binary_attack_prob * 100).toFixed(2) : null

  async function submit(label) {
    if (!flow._id || pending) return
    setPending(true)
    setErr(null)
    const cleanReason = reason.trim() || null
    try {
      await api.flows.setFeedback(flow._id, label, cleanReason)
      setFeedback(label)
      onFeedbackChange?.(flow._id, {
        label, reason: cleanReason, by: 'operator',
        at: new Date().toISOString(),
      })
    } catch (e) {
      setErr('Could not save feedback')
    } finally {
      setPending(false)
    }
  }

  // Visual cue colour for the verdict pill
  const verdictBg = isAttack ? 'var(--color-danger-bg, #fff1f1)'
                              : 'var(--color-success-bg, #ecfdf5)'
  const verdictInk = isAttack ? 'var(--color-danger-ink, #b91c1c)'
                              : 'var(--color-success-ink, #047857)'

  return (
    <div className="card flex flex-col h-full w-full min-w-0 overflow-hidden">
      {/* Header */}
      <div
        className="flex items-start justify-between gap-3 px-6 py-5"
        style={{
          background: 'linear-gradient(180deg, var(--color-card-2), transparent)',
          borderBottom: '1px solid var(--color-divider)',
        }}
      >
        <div className="min-w-0">
          <div className="flex items-center gap-2.5 mb-2 flex-wrap">
            <span
              className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-[3px] text-[11.5px] font-semibold"
              style={{ background: verdictBg, color: verdictInk }}
            >
              <span
                className="dot"
                style={{ width: 6, height: 6, borderRadius: 999, background: verdictInk }}
              />
              {flow.category || 'BENIGN'}
            </span>
            {feedback && (
              <span
                className="inline-flex items-center gap-1 rounded-full px-2 py-[3px] text-[10.5px] font-medium"
                style={{
                  background: feedback === 'confirmed' ? 'var(--color-success-bg, #ecfdf5)' : 'var(--color-danger-bg, #fff1f1)',
                  color: feedback === 'confirmed' ? 'var(--color-success-ink, #047857)' : 'var(--color-danger-ink, #b91c1c)',
                }}
              >
                {feedback === 'confirmed' ? 'Confirmed' : 'False'}
              </span>
            )}
            {flow.is_anomaly && (
              <span
                className="text-[11px] uppercase tracking-[0.06em]"
                style={{ color: 'var(--color-text-faint)' }}
              >
                · anomalous
              </span>
            )}
          </div>
          <div className="mono text-[13px] truncate" style={{ color: 'var(--color-text)' }}>
            <Link
              to={`/forensics/${flow.src_ip}`}
              onContextMenu={(e) => openIpMenu(e, flow.src_ip)}
              style={{ color: 'inherit', textDecoration: 'none' }}
            >
              {flow.src_ip}:{flow.src_port}
            </Link>
            <span style={{ color: 'var(--color-text-faint)' }}> → </span>
            <Link
              to={`/forensics/${flow.dst_ip}`}
              onContextMenu={(e) => openIpMenu(e, flow.dst_ip)}
              style={{ color: 'inherit', textDecoration: 'none' }}
            >
              {flow.dst_ip}:{flow.dst_port}
            </Link>
            <span style={{ color: 'var(--color-text-faint)' }}>
              {' · '}{flow.protocol_name}
              {' · '}{fmtTime(flow.timestamp || flow.timestamp_ms)}
              {' · '}{fmtRelative(flow.timestamp_ms)}
            </span>
          </div>
        </div>
        <button
          className="btn btn-ghost shrink-0"
          style={{ width: 32, height: 32, padding: 0 }}
          onClick={onClose}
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
        {/* Model scores */}
        <Section icon={Cpu} title="Model scores">
          <div className="grid grid-cols-3 gap-5">
            <Stat label="Predicted class" value={flow.category || '—'} />
            <Stat label="Confidence" value={conf != null ? `${conf}%` : '—'} />
            <Stat label="Binary attack" value={binPct != null ? `${binPct}%` : '—'} />
            <Stat
              label="K-Means dist."
              value={`${fmtFloat(flow.kmeans_distance, 3)}${flow.is_anomaly ? ' · anomalous' : ''}`}
            />
            <Stat label="Triggered alert" value={flow.is_alert ? 'yes' : 'no'} dim={!flow.is_alert} />
          </div>
        </Section>

        {/* Flow stats */}
        <Section
          icon={Network}
          title="Flow statistics"
          hint={flow.duration_ms != null
            ? `${fmtNum(Math.round(flow.duration_ms))} ms`
            : null}
        >
          <div className="grid grid-cols-3 gap-x-5 gap-y-4">
            <Stat label="Duration" value={
              flow.duration_ms != null ? `${fmtNum(Math.round(flow.duration_ms))} ms` : '—'
            } />
            <Stat label="Packets" value={fmtNum(flow.total_packets)} />
            <Stat label="Bytes" value={fmtBytes(flow.total_bytes)} />
            <Stat
              label="Fwd / Bwd pkts"
              value={`${fmtNum(flow.fwd_packets)} / ${fmtNum(flow.bwd_packets)}`}
            />
            <Stat
              label="SYN / RST / FIN"
              value={`${fmtNum(flow.syn_count)} / ${fmtNum(flow.rst_count)} / ${fmtNum(flow.fin_count)}`}
              dim={!flow.syn_count && !flow.rst_count && !flow.fin_count}
            />
            <Stat
              label="Avg pkt size"
              value={flow.total_packets > 0
                ? `${Math.round(flow.total_bytes / flow.total_packets)} B`
                : '—'}
            />
          </div>
        </Section>

        {/* Identity */}
        <Section icon={Activity} title="Identity">
          <div className="grid grid-cols-2 gap-x-5 gap-y-4">
            <Stat label="Source" value={`${flow.src_ip}:${flow.src_port}`} />
            <Stat label="Destination" value={`${flow.dst_ip}:${flow.dst_port}`} />
            <Stat label="Protocol" value={`${flow.protocol_name} (${flow.protocol_num})`} />
            <Stat label="Flow id" value={flow._id ? flow._id.slice(-10) : '—'} dim />
          </div>
        </Section>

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
          data-state={feedback === 'confirmed' ? 'confirmed' : undefined}
          style={{ height: 34, padding: '0 12px', fontSize: 12.5 }}
          onClick={() => submit('confirmed')}
          disabled={pending}
          title={isAttack
            ? 'Mark this attack call as correct (true positive)'
            : 'Mark this benign call as correct (true negative)'}
        >
          <ThumbsUp size={13} strokeWidth={1.7} />
          {feedback === 'confirmed' ? 'Confirmed' : 'Confirm'}
        </button>
        <button
          className="btn fb-btn"
          data-state={feedback === 'false' ? 'rejected' : undefined}
          style={{ height: 34, padding: '0 12px', fontSize: 12.5 }}
          onClick={() => submit('false')}
          disabled={pending}
          title={isAttack
            ? 'Mark this attack call as wrong (false positive)'
            : 'Mark this benign call as wrong — should have been flagged'}
        >
          <ThumbsDown size={13} strokeWidth={1.7} />
          {feedback === 'false' ? 'False' : 'False'}
        </button>
        <button
          className="btn btn-ghost ml-auto"
          style={{ height: 34, padding: '0 12px', fontSize: 12.5 }}
          onClick={() => navigate(`/forensics/${flow.src_ip}`)}
        >
          <GitBranch size={13} strokeWidth={1.7} />
          Open in Forensics
        </button>
        </div>
      </div>
    </div>
  )
}
