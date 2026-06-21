/*
 * EmptyState — reusable empty/zero-data placeholder.
 *
 * Renders an icon, a primary line, an optional secondary hint, and
 * an optional action button. The point is to turn dead-ends into
 * next-actions; an empty alert feed isn't an error, it's an
 * invitation to start a capture or run a replay.
 *
 * Usage:
 *   <EmptyState
 *     icon={Inbox}
 *     title="No alerts yet"
 *     hint="Network looks clean. Try Demo mode to see detection live."
 *     action={{ label: 'Open demo mode', onClick: () => ... }}
 *   />
 */

export default function EmptyState({
  icon: Icon,
  title,
  hint,
  action,
  // small = denser layout for sidebars; default = full hero size.
  size = 'default',
}) {
  const small = size === 'small'
  return (
    <div
      style={{
        display: 'flex', flexDirection: 'column',
        alignItems: 'center', justifyContent: 'center',
        gap: small ? 6 : 10,
        padding: small ? '24px 20px' : '40px 32px',
        textAlign: 'center',
      }}
    >
      {Icon && (
        <div
          style={{
            width: small ? 32 : 48, height: small ? 32 : 48,
            borderRadius: '50%',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            background: 'var(--color-card-2)',
            color: 'var(--color-text-faint)',
            marginBottom: small ? 0 : 6,
          }}
        >
          <Icon size={small ? 16 : 22} strokeWidth={1.4} />
        </div>
      )}
      {title && (
        <div
          style={{
            fontSize: small ? 12.5 : 14,
            fontWeight: 600,
            color: 'var(--color-text)',
            letterSpacing: '-0.005em',
          }}
        >
          {title}
        </div>
      )}
      {hint && (
        <div
          style={{
            fontSize: small ? 11 : 12,
            color: 'var(--color-text-muted)',
            lineHeight: 1.5,
            maxWidth: small ? 220 : 360,
          }}
        >
          {hint}
        </div>
      )}
      {action && (
        <button
          type="button"
          onClick={action.onClick}
          className="btn"
          style={{
            marginTop: small ? 4 : 8,
            height: small ? 28 : 32,
            padding: small ? '0 12px' : '0 14px',
            fontSize: small ? 11.5 : 12.5,
          }}
        >
          {action.icon && (
            <action.icon size={small ? 11 : 13} strokeWidth={1.7} />
          )}
          {action.label}
        </button>
      )}
    </div>
  )
}
