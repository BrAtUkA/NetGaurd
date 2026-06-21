import { ExternalLink } from 'lucide-react'

export default function MitreBadge({ alert, compact = false }) {
  const id = alert.mitre_technique_id
  const name = alert.mitre_technique_name
  const tactic = alert.mitre_tactic
  const desc = alert.mitre_description
  const url = alert.mitre_reference_url

  if (!id && !tactic) return null

  return (
    <div className={`flex flex-col gap-${compact ? 1 : 2}`}>
      <div className="flex items-center gap-2 flex-wrap">
        {id && (
          <a
            href={url || '#'}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 px-2 py-0.5 bg-[var(--color-accent-deep)] border border-[var(--color-accent-dim)] text-[var(--color-accent-bright)] font-mono text-[10.5px] tracking-[0.06em] hover:bg-[rgba(94,197,214,0.18)] transition-colors"
          >
            MITRE · {id}
            {url && <ExternalLink size={10} strokeWidth={2} />}
          </a>
        )}
        {tactic && (
          <span className="font-mono text-[10px] uppercase tracking-[0.12em] text-[var(--color-text-faint)]">
            {tactic}
          </span>
        )}
        {name && !compact && (
          <span className="font-mono text-[11px] text-[var(--color-text-muted)] tracking-tight">
            / {name}
          </span>
        )}
      </div>
      {desc && !compact && (
        <p className="text-[12px] leading-[1.55] text-[var(--color-text-muted)] max-w-prose">
          {desc}
        </p>
      )}
    </div>
  )
}
