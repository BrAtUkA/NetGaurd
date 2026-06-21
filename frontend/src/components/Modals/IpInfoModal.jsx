import { useEffect, useState } from 'react'
import {
  X, MapPin, Network, Mail, Phone, Globe, Database, AlertTriangle,
  Activity, Clock, ExternalLink, Copy, Check, Map as MapIcon,
} from 'lucide-react'
import { api } from '../../lib/api'
import { fmtNum, fmtBytes, fmtRelative } from '../../lib/format'

// Detail modal that consolidates everything we can legitimately know
// about an IP from four free sources — IPinfo API, RDAP, reverse DNS,
// and NetGuard's own flow history. Rendered on demand from places
// that have an IP context (Forensics header, World-map arc click,
// alert detail "details" button, etc).
export default function IpInfoModal({ ip, onClose }) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState(null)

  useEffect(() => {
    if (!ip) return
    let alive = true
    setLoading(true)
    setErr(null)
    api.geo.details(ip)
      .then((r) => { if (alive) { setData(r); setLoading(false) } })
      .catch((e) => { if (alive) { setErr(String(e?.message || e)); setLoading(false) } })
    return () => { alive = false }
  }, [ip])

  // Close on Esc
  useEffect(() => {
    const h = (e) => { if (e.key === 'Escape') onClose?.() }
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [onClose])

  if (!ip) return null

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-window"
        onClick={(e) => e.stopPropagation()}
        style={{
          width: 'min(720px, 92vw)',
          height: 'auto',
          maxHeight: '88vh',
          display: 'flex',
          flexDirection: 'column',
          overflow: 'hidden',
        }}
      >
        <Header ip={ip} data={data} onClose={onClose} />
        <div
          style={{
            flex: 1, minHeight: 0, overflowY: 'auto',
            padding: '18px 24px 22px',
            display: 'flex', flexDirection: 'column', gap: 16,
          }}
        >
          {loading && <SkeletonBody />}
          {err && (
            <div
              className="text-[12px] px-3 py-2 rounded-md"
              style={{
                background: 'var(--color-danger-bg, #fff1f1)',
                color: 'var(--color-danger-ink, #b91c1c)',
              }}
            >
              {err}
            </div>
          )}
          {data && !loading && <Body data={data} />}
        </div>
      </div>
    </div>
  )
}

// ─────────────────────────────────────────────────────────────────────
// Header — IP + quick badges
// ─────────────────────────────────────────────────────────────────────

function Header({ ip, data, onClose }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(ip)
      setCopied(true)
      setTimeout(() => setCopied(false), 1200)
    } catch {}
  }

  const geo = data?.geo
  const hostname = geo?.hostname || data?.ptr
  const isInternal = geo?.is_internal
  const isAnycast = geo?.anycast || geo?.is_anycast
  const traffic = data?.traffic

  return (
    <div
      style={{
        padding: '18px 24px 14px',
        borderBottom: '1px solid var(--color-divider)',
        background: 'linear-gradient(180deg, var(--color-card-2), transparent)',
      }}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2 mb-1.5">
            <span
              className="mono font-semibold"
              style={{ fontSize: 22, letterSpacing: '-0.01em', color: 'var(--color-text)' }}
            >
              {ip}
            </span>
            <button
              type="button"
              onClick={copy}
              title="Copy IP"
              className="inline-flex items-center justify-center rounded-md"
              style={{
                width: 24, height: 24,
                background: 'var(--color-card-2)',
                border: '1px solid var(--color-border)',
                color: 'var(--color-text-muted)',
                cursor: 'pointer',
              }}
            >
              {copied ? <Check size={11} strokeWidth={2.2} /> : <Copy size={11} strokeWidth={1.8} />}
            </button>
          </div>
          {hostname && (
            <div
              className="mono text-[12px] truncate"
              style={{ color: 'var(--color-text-muted)' }}
            >
              {hostname}
            </div>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {/* Badges — flow right-to-left so the most operationally
              important ones (alerts, internal) sit closest to the IP
              label. flex-wrap kicks in only when many pills are shown. */}
          <div className="flex flex-row-reverse flex-wrap items-center justify-start gap-1.5"
               style={{ maxWidth: 280 }}>
            {!isInternal && data && <Pill tone="ok">Live data</Pill>}
            {traffic?.alerts > 0 && <Pill tone="danger">{traffic.alerts} alert{traffic.alerts !== 1 ? 's' : ''}</Pill>}
            {isAnycast && <Pill tone="info">Anycast</Pill>}
            {isInternal && <Pill tone="muted">Internal / LAN</Pill>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="btn btn-ghost shrink-0"
            style={{ width: 32, height: 32, padding: 0 }}
          >
            <X size={14} strokeWidth={1.8} />
          </button>
        </div>
      </div>
    </div>
  )
}

// ─────────────────────────────────────────────────────────────────────
// Body — four sections, only rendered if their data is present
// ─────────────────────────────────────────────────────────────────────

function Body({ data }) {
  const { geo, rdap, traffic } = data
  return (
    <>
      <GeographySection geo={geo} />
      <NetworkSection geo={geo} rdap={rdap} />
      <RegistrySection rdap={rdap} ip={data.ip} />
      <TrafficSection traffic={traffic} ip={data.ip} />
    </>
  )
}

function GeographySection({ geo }) {
  if (!geo || geo.is_internal) {
    return (
      <Section icon={MapPin} title="Geography">
        <div className="text-[12px]" style={{ color: 'var(--color-text-faint)' }}>
          Internal address — no public geographic location.
        </div>
      </Section>
    )
  }
  const place = [geo.city, geo.region, geo.country_name || geo.country_code]
    .filter(Boolean).join(', ')
  const hasCoords = geo.latitude != null && geo.longitude != null
  const coordsStr = hasCoords
    ? `${geo.latitude.toFixed(4)}, ${geo.longitude.toFixed(4)}`
    : null
  // Google Maps deep-link. `q=lat,lon` drops a pin at the location
  // and works in both web and the mobile apps that handle the URL.
  const mapsHref = hasCoords
    ? `https://www.google.com/maps?q=${geo.latitude},${geo.longitude}`
    : null
  return (
    <Section icon={MapPin} title="Geography">
      <KVList>
        <KV label="Location" value={place || 'Unknown'} />
        {coordsStr && (
          <KV label="Coordinates" mono value={(
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              {coordsStr}
              <a
                href={mapsHref}
                target="_blank"
                rel="noopener noreferrer"
                title="Open in Google Maps (new tab)"
                aria-label="Open coordinates in Google Maps"
                className="inline-flex items-center justify-center rounded-md"
                style={{
                  width: 22, height: 22,
                  color: 'var(--color-text-muted)',
                  background: 'var(--color-card-2)',
                  border: '1px solid var(--color-border)',
                  textDecoration: 'none',
                  transition: 'all 140ms ease',
                }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.color = 'var(--color-accent)'
                  e.currentTarget.style.borderColor = 'var(--color-accent)'
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.color = 'var(--color-text-muted)'
                  e.currentTarget.style.borderColor = 'var(--color-border)'
                }}
              >
                <MapIcon size={11} strokeWidth={1.8} />
              </a>
            </span>
          )} />
        )}
        {geo.timezone && <KV label="Timezone" mono value={geo.timezone} />}
        {geo.postal && <KV label="Postal" mono value={geo.postal} />}
        {geo.continent_code && <KV label="Continent" value={geo.continent_code} />}
      </KVList>
    </Section>
  )
}

function NetworkSection({ geo, rdap }) {
  const asn = geo?.asn || rdap?.handle
  const asName = geo?.as_name || rdap?.org_name
  const asDomain = geo?.as_domain
  if (!asn && !asName) return null
  return (
    <Section icon={Network} title="Network">
      <KVList>
        {asName && <KV label="Operator" value={asName} />}
        {asn && <KV label="ASN" mono value={asn} />}
        {asDomain && (
          <KV label="Domain" mono
            value={(
              <a
                href={`https://${asDomain}`}
                target="_blank"
                rel="noopener noreferrer"
                style={{ color: 'var(--color-accent)', textDecoration: 'none' }}
              >
                {asDomain}
              </a>
            )}
          />
        )}
      </KVList>
    </Section>
  )
}

function RegistrySection({ rdap, ip }) {
  if (!rdap) return null
  return (
    <Section
      icon={Database}
      title="Registry"
      hint={rdap.registry || null}
    >
      <KVList>
        {rdap.cidr && <KV label="Range (CIDR)" mono value={rdap.cidr} />}
        {(rdap.start_address && rdap.end_address) && (
          <KV label="Block" mono value={`${rdap.start_address} – ${rdap.end_address}`} />
        )}
        {rdap.org_name && <KV label="Registrant" value={rdap.org_name} />}
        {rdap.handle && <KV label="Handle" mono value={rdap.handle} />}
        {rdap.country && <KV label="Allocated to" value={rdap.country} />}
        {rdap.registered && (
          <KV label="Registered" mono value={fmtDate(rdap.registered)} />
        )}
        {rdap.last_changed && rdap.last_changed !== rdap.registered && (
          <KV label="Last changed" mono value={fmtDate(rdap.last_changed)} />
        )}

        {/* Abuse contact — visually distinct since this is the
            actionable bit when you want to file a report. */}
        {(rdap.abuse_email || rdap.abuse_phone) && (
          <div
            style={{
              gridColumn: '1 / -1',
              marginTop: 4, padding: '10px 12px',
              borderRadius: 8,
              background: 'var(--color-warn-bg, rgba(245, 158, 11, 0.07))',
              border: '1px solid var(--color-warn-bd, rgba(245, 158, 11, 0.18))',
              display: 'flex', flexDirection: 'column', gap: 4,
            }}
          >
            <div
              className="text-[10.5px] uppercase tracking-[0.05em] font-semibold mb-0.5"
              style={{ color: 'var(--color-warn-ink, #b45309)' }}
            >
              Abuse contact
            </div>
            {rdap.abuse_email && (
              <a
                href={`mailto:${rdap.abuse_email}?subject=Abuse%20report%20-%20${encodeURIComponent(ip)}`}
                className="inline-flex items-center gap-1.5 text-[12.5px] mono"
                style={{ color: 'var(--color-text)', textDecoration: 'none' }}
              >
                <Mail size={11} strokeWidth={1.8} style={{ color: 'var(--color-text-muted)' }} />
                {rdap.abuse_email}
              </a>
            )}
            {rdap.abuse_phone && (
              <span className="inline-flex items-center gap-1.5 text-[12.5px] mono"
                    style={{ color: 'var(--color-text-muted)' }}>
                <Phone size={11} strokeWidth={1.8} />
                {rdap.abuse_phone}
              </span>
            )}
          </div>
        )}
      </KVList>
    </Section>
  )
}

function TrafficSection({ traffic, ip }) {
  if (!traffic || traffic.flows === 0) {
    return (
      <Section icon={Activity} title="Your traffic (last 24h)">
        <div className="text-[12px]" style={{ color: 'var(--color-text-faint)' }}>
          No flows recorded for this IP in the last 24 hours.
        </div>
      </Section>
    )
  }
  const dirLabel = traffic.outbound_flows && traffic.inbound_flows
    ? `${fmtNum(traffic.outbound_flows)} out · ${fmtNum(traffic.inbound_flows)} in`
    : traffic.outbound_flows
      ? `${fmtNum(traffic.outbound_flows)} outbound`
      : `${fmtNum(traffic.inbound_flows)} inbound`
  return (
    <Section icon={Activity} title="Your traffic (last 24h)"
             hint={dirLabel}>
      <KVList>
        <KV label="Flows" mono value={fmtNum(traffic.flows)} />
        <KV label="Alerts" mono value={
          traffic.alerts > 0 ? (
            <span style={{ color: 'var(--color-crit-ink, #b91c1c)', fontWeight: 600 }}>
              {fmtNum(traffic.alerts)}
            </span>
          ) : fmtNum(traffic.alerts)
        } />
        {traffic.anomalies > 0 && (
          <KV label="Anomalies" mono value={fmtNum(traffic.anomalies)} />
        )}
        <KV label="Bytes" mono value={fmtBytes(traffic.total_bytes)} />
        <KV label="Packets" mono value={fmtNum(traffic.total_packets)} />
        {traffic.first_seen && (
          <KV label="First seen" mono
              value={<TimestampWithRelative iso={traffic.first_seen} />} />
        )}
        {traffic.last_seen && (
          <KV label="Last seen" mono
              value={<TimestampWithRelative iso={traffic.last_seen} />} />
        )}

        {traffic.top_ports && traffic.top_ports.length > 0 && (
          <div style={{ gridColumn: '1 / -1', marginTop: 2 }}>
            <div className="text-[10.5px] uppercase tracking-[0.05em] mb-1.5"
                 style={{ color: 'var(--color-text-faint)' }}>
              Top ports
            </div>
            <div className="flex flex-wrap gap-1.5">
              {traffic.top_ports.map((p) => (
                <span
                  key={p.port}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md mono text-[11px]"
                  style={{
                    background: 'var(--color-card-2)',
                    border: '1px solid var(--color-border)',
                    color: 'var(--color-text)',
                  }}
                >
                  <span style={{ fontWeight: 600 }}>{p.port}</span>
                  <span style={{ color: 'var(--color-text-faint)', fontSize: 10 }}>
                    ({fmtNum(p.flow_count)})
                  </span>
                </span>
              ))}
            </div>
          </div>
        )}

        {traffic.top_categories && traffic.top_categories.length > 0
          && traffic.top_categories.some((c) => c.category !== 'BENIGN') && (
          <div style={{ gridColumn: '1 / -1', marginTop: 2 }}>
            <div className="text-[10.5px] uppercase tracking-[0.05em] mb-1.5"
                 style={{ color: 'var(--color-text-faint)' }}>
              Verdicts
            </div>
            <div className="flex flex-wrap gap-1.5">
              {traffic.top_categories.map((c) => (
                <span
                  key={c.category}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px]"
                  style={{
                    background: c.category === 'BENIGN' ? 'var(--color-card-2)' : 'var(--color-crit-bg, #fef2f2)',
                    color: c.category === 'BENIGN' ? 'var(--color-text-muted)' : 'var(--color-crit-ink, #b91c1c)',
                    border: '1px solid ' + (c.category === 'BENIGN' ? 'var(--color-border)' : 'var(--color-crit-ink, #b91c1c)'),
                    fontWeight: 600,
                  }}
                >
                  {c.category}
                  <span style={{ fontSize: 10, fontWeight: 500, opacity: 0.7 }}>
                    {fmtNum(c.count)}
                  </span>
                </span>
              ))}
            </div>
          </div>
        )}
      </KVList>
    </Section>
  )
}

// ─────────────────────────────────────────────────────────────────────
// Reusable primitives
// ─────────────────────────────────────────────────────────────────────

function Section({ icon: Icon, title, hint, children }) {
  return (
    <section>
      <div className="flex items-center gap-2 mb-2.5">
        <Icon size={13} strokeWidth={1.7} style={{ color: 'var(--color-text-faint)' }} />
        <span
          className="text-[11px] font-semibold uppercase tracking-[0.04em]"
          style={{ color: 'var(--color-text-muted)' }}
        >
          {title}
        </span>
        <span className="flex-1 h-px" style={{ background: 'var(--color-divider)' }} />
        {hint && (
          <span className="text-[10.5px] mono" style={{ color: 'var(--color-text-faint)' }}>
            {hint}
          </span>
        )}
      </div>
      <div>{children}</div>
    </section>
  )
}

function KVList({ children }) {
  return (
    <div style={{ display: 'grid', gridTemplateColumns: '120px 1fr', columnGap: 14, rowGap: 6, fontSize: 12.5 }}>
      {children}
    </div>
  )
}

function KV({ label, value, mono = false }) {
  return (
    <>
      <div style={{ color: 'var(--color-text-faint)', fontSize: 11.5 }}>{label}</div>
      <div
        className={mono ? 'mono' : ''}
        style={{ color: 'var(--color-text)', wordBreak: 'break-word' }}
      >
        {value ?? '—'}
      </div>
    </>
  )
}

function Pill({ tone, children }) {
  const styles = {
    muted:  { bg: 'var(--color-card-2)',         fg: 'var(--color-text-muted)', bd: 'var(--color-border)' },
    info:   { bg: 'var(--color-info-bg)',        fg: 'var(--color-info-ink)',   bd: 'var(--color-info-ink)' },
    ok:     { bg: 'var(--color-low-bg, #ecfdf5)',fg: 'var(--color-low-ink, #047857)', bd: 'var(--color-low-ink, #047857)' },
    danger: { bg: 'var(--color-crit-bg, #fef2f2)',fg: 'var(--color-crit-ink, #b91c1c)',bd: 'var(--color-crit-ink, #b91c1c)' },
  }[tone] || {}
  return (
    <span
      className="inline-flex items-center gap-1 px-2 py-[2px] rounded-full text-[10.5px] font-semibold"
      style={{
        background: styles.bg, color: styles.fg, border: `1px solid ${styles.bd}`,
      }}
    >
      {children}
    </span>
  )
}

function SkeletonBody() {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {[1,2,3].map((i) => (
        <div key={i}>
          <div style={{
            height: 12, width: 90, marginBottom: 12,
            background: 'var(--color-card-2)', borderRadius: 4, opacity: 0.5,
          }} />
          {[1,2,3,4].map((j) => (
            <div key={j} style={{ display: 'grid', gridTemplateColumns: '120px 1fr', columnGap: 14, marginBottom: 6 }}>
              <div style={{ height: 10, background: 'var(--color-card-2)', borderRadius: 4, opacity: 0.5 }} />
              <div style={{ height: 10, background: 'var(--color-card-2)', borderRadius: 4, opacity: 0.3, width: '60%' }} />
            </div>
          ))}
        </div>
      ))}
    </div>
  )
}

function fmtDate(iso) {
  if (!iso) return null
  try {
    const d = new Date(iso)
    if (isNaN(d.getTime())) return iso
    return d.toISOString().slice(0, 10)
  } catch { return iso }
}

// Renders a full local timestamp (YYYY-MM-DD HH:MM:SS) on top with a
// small muted relative-ago underneath. The exact timestamp answers
// "when precisely?" while the relative line keeps "how long ago?" at
// a glance without forcing the operator to do mental math.
function TimestampWithRelative({ iso }) {
  if (!iso) return <span>—</span>
  const d = new Date(iso)
  if (isNaN(d.getTime())) return <span>{iso}</span>
  const pad = (n) => String(n).padStart(2, '0')
  const absolute =
    `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
  return (
    <span style={{ display: 'inline-flex', flexDirection: 'column', lineHeight: 1.25 }}>
      <span>{absolute}</span>
      <span style={{ fontSize: 10.5, color: 'var(--color-text-faint)', fontFamily: 'inherit' }}>
        {fmtRelative(d.getTime())}
      </span>
    </span>
  )
}
