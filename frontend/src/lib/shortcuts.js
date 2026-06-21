import { useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { useStore } from './store'

/*
 * Global keyboard shortcuts. Mounted once in App.jsx.
 *
 * Conventions follow Linear / GitHub style:
 *   g + a            jump to Live monitor
 *   g + f            jump to Forensics
 *   g + m            jump to World map
 *   g + s            open Settings
 *   /                focus the search input on the current page
 *                    (any <input data-shortcut="search">)
 *   ?                open the shortcut reference sheet
 *   esc              close shortcut sheet, settings, ip-info modal
 *
 * The `g` chord works like this: pressing `g` arms a one-shot listener
 * that consumes the very next key. If the second key is one of the
 * mapped letters within ~1.2s, we fire the action. Otherwise the chord
 * silently times out.
 *
 * The handler is skipped entirely when an editable element has focus
 * so typing inside inputs, textareas, or contenteditable nodes never
 * triggers navigation.
 */

const G_CHORD_TIMEOUT_MS = 1200

function isEditable(target) {
  if (!target) return false
  const tag = target.tagName?.toLowerCase()
  if (tag === 'input' || tag === 'textarea' || tag === 'select') return true
  if (target.isContentEditable) return true
  return false
}

export function useGlobalShortcuts() {
  const navigate = useNavigate()
  const setSettingsOpen     = useStore((s) => s.setSettingsOpen)
  const setShortcutSheetOpen = useStore((s) => s.setShortcutSheetOpen)
  const closeIpInfo         = useStore((s) => s.closeIpInfo)
  const shortcutSheetOpen   = useStore((s) => s.shortcutSheetOpen)
  const settingsOpen        = useStore((s) => s.settingsOpen)
  const ipInfoIp            = useStore((s) => s.ipInfoIp)

  useEffect(() => {
    let gArmed = false
    let gTimer = null

    function disarmG() {
      gArmed = false
      if (gTimer) { clearTimeout(gTimer); gTimer = null }
    }

    function onKey(e) {
      // Escape closes the topmost modal regardless of focus.
      if (e.key === 'Escape') {
        if (shortcutSheetOpen) { setShortcutSheetOpen(false); return }
        if (ipInfoIp)          { closeIpInfo(); return }
        if (settingsOpen)      { setSettingsOpen(false); return }
        return
      }

      // Inside text inputs, bail before consuming anything else. The
      // user expects normal typing to work.
      if (isEditable(e.target)) return

      // Ignore modifier-keyed shortcuts so we don't fight with the
      // browser (Ctrl+F, Cmd+K, etc).
      if (e.ctrlKey || e.metaKey || e.altKey) return

      // `/` focuses the page-local search input, if there is one.
      if (e.key === '/') {
        const el = document.querySelector('input[data-shortcut="search"]')
        if (el) {
          e.preventDefault()
          el.focus()
          // Select existing text so a fresh type replaces it.
          try { el.select() } catch {}
        }
        return
      }

      // `?` opens the shortcut sheet. Shift+/ on US layouts emits '?'
      // but some layouts emit the literal — we accept either.
      if (e.key === '?') {
        e.preventDefault()
        setShortcutSheetOpen(true)
        return
      }

      // The `g` chord.
      if (gArmed) {
        const k = e.key.toLowerCase()
        disarmG()
        if (k === 'a') { e.preventDefault(); navigate('/');          return }
        if (k === 'f') { e.preventDefault(); navigate('/forensics'); return }
        if (k === 'm') { e.preventDefault(); navigate('/map');       return }
        if (k === 's') { e.preventDefault(); setSettingsOpen(true);  return }
        // Any other key cancels silently.
        return
      }
      if (e.key.toLowerCase() === 'g') {
        gArmed = true
        gTimer = setTimeout(disarmG, G_CHORD_TIMEOUT_MS)
      }
    }

    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('keydown', onKey)
      disarmG()
    }
  }, [
    navigate, setSettingsOpen, setShortcutSheetOpen, closeIpInfo,
    shortcutSheetOpen, settingsOpen, ipInfoIp,
  ])
}
