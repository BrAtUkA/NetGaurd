import { ChevronRight } from 'lucide-react'
import MulticlassBar from './MulticlassBar'
import { fmtRelative } from '../../lib/format'
import { useStore } from '../../lib/store'
import { useIpContextMenu } from '../Context/IpContextMenu'

export default function AlertRow({ alert, selected, onSelect }) {
  const sev = alert.severity || 'LOW'
  const showMitre = useStore((s) => s.showMitre)
  const openIpMenu = useIpContextMenu()

  return (
    <div
      data-sev={sev}
      data-severity={sev}
      onClick={() => onSelect?.(alert._id)}
      className={`alert-row ${alert._new ? 'alert-new' : ''}`}
      style={{
        display: 'grid',
        gridTemplateColumns: '1fr auto',
        gap: 12,
        padding: '14px 20px',
        borderBottom: '1px solid var(--color-divider)',
        cursor: 'pointer',
        background: selected ? 'var(--color-accent-soft)' : 'transparent',
        transition: 'background 140ms ease',
      }}
      onMouseEnter={(e) => { if (!selected) e.currentTarget.style.background = 'var(--color-hover)' }}
      onMouseLeave={(e) => { if (!selected) e.currentTarget.style.background = 'transparent' }}
    >
      <div style={{ minWidth: 0 }}>
        <div
          className="flex items-center gap-2 mb-1.5"
          style={{ flexWrap: 'nowrap', overflow: 'hidden', minWidth: 0 }}
        >
          <span className="sev-badge shrink-0">
            <span className="dot" />
            {alert.category}
          </span>
          {alert.confidence != null && (
            <span
              className="mono text-[12px] shrink-0"
              style={{ color: 'var(--color-text-muted)' }}
            >
              {(alert.confidence * 100).toFixed(1)}%
            </span>
          )}
          {alert.decision_signal && (
            <span
              className="text-[11.5px] truncate"
              style={{ color: 'var(--color-text-faint)' }}
            >
              {alert.decision_signal}
            </span>
          )}
          {showMitre && alert.mitre_technique_id && (
            <span
              className="mono text-[11px] font-medium px-2 py-[2px] rounded-full shrink-0"
              style={{ background: 'var(--color-info-bg)', color: 'var(--color-info-ink)' }}
            >
              {alert.mitre_technique_id}
            </span>
          )}
          {alert.feedback?.label && (
            <span
              className="ml-auto w-1.5 h-1.5 rounded-full shrink-0"
              style={{
                background:
                  alert.feedback.label === 'true_positive'  ? 'var(--color-low-dot)'  :
                  alert.feedback.label === 'false_positive' ? 'var(--color-crit-dot)' :
                                                              'var(--color-med-dot)',
              }}
              title={`feedback: ${alert.feedback.label}`}
            />
          )}
        </div>

        <div
          className="mono text-[12.5px] mb-2 truncate"
          style={{ color: 'var(--color-text)' }}
        >
          <span
            onContextMenu={(e) => openIpMenu(e, alert.src_ip)}
            style={{ cursor: 'context-menu' }}
            title={`Right-click for actions on ${alert.src_ip}`}
          >
            {alert.src_ip}
            <span style={{ color: 'var(--color-text-faint)' }}>:{alert.src_port}</span>
          </span>
          <span style={{ margin: '0 8px', color: 'var(--color-text-faint)' }}>→</span>
          <span
            onContextMenu={(e) => openIpMenu(e, alert.dst_ip)}
            style={{ cursor: 'context-menu' }}
            title={`Right-click for actions on ${alert.dst_ip}`}
          >
            {alert.dst_ip}
            <span style={{ color: 'var(--color-text-faint)' }}>:{alert.dst_port}</span>
          </span>
          <span style={{ margin: '0 8px', color: 'var(--color-text-disabled)' }}>·</span>
          <span style={{ color: 'var(--color-text-faint)' }}>{alert.protocol_name}</span>
        </div>

        {alert.multiclass_probs && (
          <MulticlassBar probs={alert.multiclass_probs} predictedClass={alert.category} height={5} />
        )}
      </div>

      <div
        className="flex flex-col items-end justify-between gap-1.5 pl-2"
        style={{ flexShrink: 0 }}
      >
        <ChevronRight
          size={14}
          strokeWidth={1.6}
          style={{
            color: 'var(--color-text-faint)',
            transform: selected ? 'rotate(90deg)' : 'none',
            transition: 'transform 200ms ease',
          }}
        />
        <span
          className="mono text-[11px]"
          style={{ color: 'var(--color-text-faint)' }}
        >
          {fmtRelative(alert.timestamp_ms)}
        </span>
      </div>
    </div>
  )
}
