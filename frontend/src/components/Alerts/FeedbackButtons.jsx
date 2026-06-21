import { useState } from 'react'
import { Check, X, AlertCircle } from 'lucide-react'
import { api } from '../../lib/api'

const labels = [
  { id: 'true_positive',  text: 'True Positive',   icon: Check,       tone: 'good' },
  { id: 'false_positive', text: 'False Positive',  icon: X,           tone: 'bad' },
  { id: 'needs_review',   text: 'Review',          icon: AlertCircle, tone: 'neutral' },
]

const toneClass = {
  good: 'hover:border-[var(--color-low)] hover:text-[var(--color-low)]',
  bad: 'hover:border-[var(--color-critical)] hover:text-[var(--color-critical)]',
  neutral: 'hover:border-[var(--color-medium)] hover:text-[var(--color-medium)]',
}
const activeToneClass = {
  good:    'border-[var(--color-low)] text-[var(--color-low)] bg-[var(--color-low-deep)]',
  bad:     'border-[var(--color-critical)] text-[var(--color-critical)] bg-[var(--color-critical-deep)]',
  neutral: 'border-[var(--color-medium)] text-[var(--color-medium)] bg-[var(--color-medium-deep)]',
}

export default function FeedbackButtons({ alert, onUpdate }) {
  const [busy, setBusy] = useState(null)
  const current = alert.feedback?.label || null

  async function set(label) {
    if (busy) return
    setBusy(label)
    try {
      await api.alerts.setFeedback(alert._id, label)
      onUpdate?.({ ...alert, feedback: { label, by: 'operator', at: new Date().toISOString() } })
    } catch (e) {
      console.warn('feedback failed', e)
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="flex items-center gap-2">
      <span className="label-eyebrow shrink-0">Feedback</span>
      {labels.map((l) => {
        const Icon = l.icon
        const isActive = current === l.id
        const isBusy = busy === l.id
        return (
          <button
            key={l.id}
            type="button"
            onClick={() => set(l.id)}
            disabled={busy !== null}
            className={`btn !h-7 !px-2.5 !text-[10px] ${
              isActive ? activeToneClass[l.tone] : toneClass[l.tone]
            }`}
          >
            <Icon size={11} strokeWidth={2} />
            {isBusy ? '…' : l.text}
          </button>
        )
      })}
    </div>
  )
}
