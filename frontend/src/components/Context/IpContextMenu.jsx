import { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Search, Globe, Info, Copy, Check, X,
} from 'lucide-react'
import { useStore } from '../../lib/store'

/*
 * Right-click context menu for any IP shown in the dashboard.
 *
 * Single component lives at app root via <IpContextMenuProvider>.
 * Any consumer (alert rows, flow rows, detail cards, map sidebar
 * entries, etc.) gets a handler via the `useIpContextMenu()` hook:
 *
 *     const openMenu = useIpContextMenu()
 *     <span onContextMenu={(e) => openMenu(e, ip)}>{ip}</span>
 *
 * The handler positions the menu at the mouse coords and clamps so
 * the menu never falls off-screen. Closes on Esc, scroll, resize, or
 * a click outside.
 */

const IpContextMenuCtx = createContext({ open: () => {} })

export function useIpContextMenu() {
  return useContext(IpContextMenuCtx).open
}

const MENU_W = 220
const MENU_H_ESTIMATE = 220  // tight enough for clamping math; actual height auto

export function IpContextMenuProvider({ children }) {
  const [state, setState] = useState(null) // { ip, x, y }

  const open = useCallback((e, ip) => {
    if (!ip) return
    if (e?.preventDefault) e.preventDefault()
    if (e?.stopPropagation) e.stopPropagation()
    const x = Math.max(8, Math.min(window.innerWidth  - MENU_W - 8, e.clientX))
    const y = Math.max(8, Math.min(window.innerHeight - MENU_H_ESTIMATE - 8, e.clientY))
    setState({ ip, x, y })
  }, [])

  const close = useCallback(() => setState(null), [])

  useEffect(() => {
    if (!state) return
    // Outside-click via window mousedown (capture so we beat React's bubble)
    const onClick = (e) => {
      const menu = document.getElementById('ip-context-menu-root')
      if (menu && menu.contains(e.target)) return
      close()
    }
    const onKey = (e) => { if (e.key === 'Escape') close() }
    const onScroll = () => close()
    window.addEventListener('mousedown', onClick, true)
    window.addEventListener('keydown',   onKey)
    window.addEventListener('scroll',    onScroll, true)
    window.addEventListener('resize',    close)
    window.addEventListener('contextmenu', onClick, true)  // close current on right-click elsewhere
    return () => {
      window.removeEventListener('mousedown', onClick, true)
      window.removeEventListener('keydown',   onKey)
      window.removeEventListener('scroll',    onScroll, true)
      window.removeEventListener('resize',    close)
      window.removeEventListener('contextmenu', onClick, true)
    }
  }, [state, close])

  return (
    <IpContextMenuCtx.Provider value={{ open }}>
      {children}
      {state && <Menu state={state} onClose={close} />}
    </IpContextMenuCtx.Provider>
  )
}

function Menu({ state, onClose }) {
  const { ip, x, y } = state
  const navigate = useNavigate()
  const openIpInfo = useStore((s) => s.openIpInfo)
  const setHighlightedIp = useStore((s) => s.setHighlightedIp)
  const [copied, setCopied] = useState(false)

  const items = [
    {
      icon: Info, label: 'Show IP details',
      hint: 'Open the geo + registry + traffic modal',
      onClick: () => { openIpInfo(ip); onClose() },
    },
    {
      icon: Search, label: 'View in Forensics',
      hint: 'Filter the timeline to this IP',
      onClick: () => { navigate(`/forensics/${ip}`); onClose() },
    },
    {
      icon: Globe, label: 'Highlight on World map',
      hint: 'Jump to the map and dim other arcs',
      onClick: () => {
        setHighlightedIp(ip)
        navigate(`/map`)
        onClose()
      },
    },
    {
      icon: copied ? Check : Copy,
      label: copied ? 'Copied' : 'Copy IP',
      hint: ip,
      onClick: async () => {
        try {
          await navigator.clipboard.writeText(ip)
          setCopied(true)
          setTimeout(onClose, 350)
        } catch {
          onClose()
        }
      },
    },
  ]

  return (
    <div
      id="ip-context-menu-root"
      role="menu"
      aria-label={`Actions for ${ip}`}
      // Stop right-clicks INSIDE the menu from being captured by the
      // global handler above and immediately closing it.
      onContextMenu={(e) => e.preventDefault()}
      style={{
        position: 'fixed',
        left: x, top: y,
        width: MENU_W,
        zIndex: 1000,
        background: 'var(--color-bg)',
        border: '1px solid var(--color-border)',
        borderRadius: 10,
        boxShadow:
          '0 0 0 1px var(--color-border), 0 12px 40px -8px rgba(0,0,0,0.45)',
        padding: '6px 0',
        animation: 'fadeIn 90ms ease',
        userSelect: 'none',
      }}
    >
      {/* Header — the IP itself */}
      <div
        style={{
          display: 'flex', alignItems: 'center', gap: 6,
          padding: '4px 12px 8px',
          borderBottom: '1px solid var(--color-divider)',
        }}
      >
        <span
          className="mono"
          style={{
            fontSize: 12, fontWeight: 600,
            color: 'var(--color-text)',
            overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: 1,
          }}
        >
          {ip}
        </span>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close menu"
          style={{
            width: 18, height: 18,
            display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
            color: 'var(--color-text-faint)',
            background: 'transparent', border: 'none',
            cursor: 'pointer', padding: 0,
          }}
        >
          <X size={11} strokeWidth={2} />
        </button>
      </div>

      {/* Items */}
      <div style={{ padding: '4px 0' }}>
        {items.map((it, i) => {
          const Icon = it.icon
          return (
            <button
              key={i}
              type="button"
              role="menuitem"
              onClick={it.onClick}
              title={it.hint}
              style={{
                width: '100%',
                display: 'flex', alignItems: 'center', gap: 10,
                padding: '7px 12px',
                background: 'transparent',
                border: 'none',
                color: 'var(--color-text)',
                fontSize: 12.5,
                cursor: 'pointer',
                textAlign: 'left',
              }}
              onMouseEnter={(e) => e.currentTarget.style.background = 'var(--color-hover)'}
              onMouseLeave={(e) => e.currentTarget.style.background = 'transparent'}
            >
              <Icon size={13} strokeWidth={1.7}
                    style={{ color: 'var(--color-text-muted)', flexShrink: 0 }} />
              <span style={{ flex: 1 }}>{it.label}</span>
            </button>
          )
        })}
      </div>
    </div>
  )
}
