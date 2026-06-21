import { Link } from 'react-router-dom'
import { Activity } from 'lucide-react'
import { fmtTime, fmtRelative, fmtNum } from '../../lib/format'
import { useIpContextMenu } from '../Context/IpContextMenu'

function severityFor(cat) {
  switch (cat) {
    case 'DDoS': case 'DoS': return 'CRITICAL'
    case 'Bot': case 'Infiltration': case 'WebAttack': return 'HIGH'
    case 'BruteForce': case 'UNKNOWN_ATTACK': return 'MEDIUM'
    case 'PortScan': case 'ANOMALY': return 'LOW'
    default: return 'LOW'
  }
}

export default function FlowRow({ flow, onSelect, selected }) {
  const isAttack = flow.category && flow.category !== 'BENIGN'
  const sev = isAttack ? severityFor(flow.category) : null
  const clickable = typeof onSelect === 'function'
  const openIpMenu = useIpContextMenu()

  return (
    <div
      role={clickable ? 'button' : undefined}
      tabIndex={clickable ? 0 : undefined}
      onClick={clickable ? () => onSelect(flow) : undefined}
      onKeyDown={clickable ? (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(flow) }
      } : undefined}
      data-sev={sev || 'LOW'}
      data-selected={selected || undefined}
      style={{
        display: 'grid',
        gridTemplateColumns: '1fr auto',
        gap: 12,
        padding: '12px 20px',
        borderBottom: '1px solid var(--color-divider)',
        transition: 'background 140ms ease',
        cursor: clickable ? 'pointer' : 'default',
        background: selected ? 'var(--color-hover)' : 'transparent',
      }}
      onMouseEnter={(e) => { if (!selected) e.currentTarget.style.background = 'var(--color-hover)' }}
      onMouseLeave={(e) => { if (!selected) e.currentTarget.style.background = 'transparent' }}
    >
      <div className="min-w-0">
        <div className="flex items-center gap-2 mb-1 text-[11.5px]" style={{ color: 'var(--color-text-muted)' }}>
          <span className="mono" style={{ color: 'var(--color-text-faint)' }}>
            {fmtTime(flow.timestamp || flow.timestamp_ms)}
          </span>
          {isAttack ? (
            <span className="sev-badge">
              <span className="dot" />
              {flow.category}
            </span>
          ) : (
            <span
              className="inline-flex items-center gap-1 text-[11px]"
              style={{ color: 'var(--color-text-faint)' }}
            >
              <Activity size={10} strokeWidth={1.6} />
              Benign
            </span>
          )}
          {isAttack && flow.confidence != null && (
            <span className="mono text-[10.5px]" style={{ color: 'var(--color-text-muted)' }}>
              {(flow.confidence * 100).toFixed(0)}%
            </span>
          )}
          {flow.feedback?.label && (
            <span
              className="ml-auto w-1.5 h-1.5 rounded-full shrink-0"
              style={{
                background: flow.feedback.label === 'confirmed'
                  ? 'var(--color-low-dot)'
                  : 'var(--color-crit-dot)',
              }}
              title={`feedback: ${flow.feedback.label}`}
            />
          )}
        </div>
        <div className="flex items-center gap-2 mono text-[12px]">
          <Link
            to={`/forensics/${flow.src_ip}`}
            onClick={(e) => e.stopPropagation()}
            onContextMenu={(e) => openIpMenu(e, flow.src_ip)}
            style={{
              color: isAttack ? 'var(--color-text)' : 'var(--color-text-muted)',
              textDecoration: 'none',
            }}
            onMouseEnter={(e) => e.currentTarget.style.color = 'var(--color-accent)'}
            onMouseLeave={(e) => e.currentTarget.style.color = isAttack ? 'var(--color-text)' : 'var(--color-text-muted)'}
          >
            {flow.src_ip}<span style={{ color: 'var(--color-text-faint)' }}>:{flow.src_port}</span>
          </Link>
          <span style={{ color: 'var(--color-text-faint)' }}>→</span>
          <Link
            to={`/forensics/${flow.dst_ip}`}
            onClick={(e) => e.stopPropagation()}
            onContextMenu={(e) => openIpMenu(e, flow.dst_ip)}
            style={{
              color: isAttack ? 'var(--color-text)' : 'var(--color-text-muted)',
              textDecoration: 'none',
            }}
            onMouseEnter={(e) => e.currentTarget.style.color = 'var(--color-accent)'}
            onMouseLeave={(e) => e.currentTarget.style.color = isAttack ? 'var(--color-text)' : 'var(--color-text-muted)'}
          >
            {flow.dst_ip}<span style={{ color: 'var(--color-text-faint)' }}>:{flow.dst_port}</span>
          </Link>
          <span style={{ color: 'var(--color-text-disabled)' }}>·</span>
          <span style={{ color: 'var(--color-text-faint)' }}>{flow.protocol_name}</span>
        </div>
      </div>
      <div className="flex flex-col items-end justify-center text-right shrink-0">
        <span className="mono text-[10.5px]" style={{ color: 'var(--color-text-muted)' }}>
          {fmtNum(flow.total_packets)} pkt
        </span>
        <span className="mono text-[9.5px]" style={{ color: 'var(--color-text-faint)' }}>
          {fmtRelative(flow.timestamp_ms)}
        </span>
      </div>
    </div>
  )
}
